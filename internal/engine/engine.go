//go:build windows

package engine

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"lanshaper/internal/arp"
	"lanshaper/internal/discovery"
	"lanshaper/internal/packet"
	"lanshaper/internal/pcap"
	"lanshaper/internal/shaper"
)

// StatusDTO summarizes runtime health, driver status, active profile, and adapter details for the UI/tray.
type StatusDTO struct {
	Ready           bool                       `json:"ready"`
	IsAdmin         bool                       `json:"isAdmin"`
	MonitoringAll   bool                       `json:"monitoringAll"`
	AutoStart       bool                       `json:"autoStart"`
	ActiveProfile   string                     `json:"activeProfile"`
	Profiles        []discovery.ProfileSummary `json:"profiles"`
	Driver          pcap.DriverInfo            `json:"driver"`
	AdapterName     string                     `json:"adapterName"`
	AdapterDesc     string                     `json:"adapterDesc"`
	LocalIP         string                     `json:"localIP"`
	LocalMAC        string                     `json:"localMAC"`
	GatewayIP       string                     `json:"gatewayIP"`
	GatewayMAC      string                     `json:"gatewayMAC"`
	CIDR            string                     `json:"cidr"`
	ActiveRuleCount int                        `json:"activeRuleCount"`
	Scanning        bool                       `json:"scanning"`
	StartupError    string                     `json:"startupError,omitempty"`
}

// DeviceDTO describes one discovered LAN device, its identity/type, live traffic, and active shaping rules.
type DeviceDTO struct {
	IP                string  `json:"ip"`
	MAC               string  `json:"mac"`
	Vendor            string  `json:"vendor"`
	Hostname          string  `json:"hostname"`
	DeviceType        string  `json:"deviceType"`
	Model             string  `json:"model"`
	Nickname          string  `json:"nickname"`
	IsHost            bool    `json:"isHost"`
	IsGateway         bool    `json:"isGateway"`
	DownloadBps       float64 `json:"downloadBps"`
	UploadBps         float64 `json:"uploadBps"`
	DownloadLimitKBps int64   `json:"downloadLimitKBps"`
	UploadLimitKBps   int64   `json:"uploadLimitKBps"`
	Blocked           bool    `json:"blocked"`
	TotalDownBytes    uint64  `json:"totalDownBytes"`
	TotalUpBytes      uint64  `json:"totalUpBytes"`
	DroppedPackets    uint64  `json:"droppedPackets"`
	LastSeen          string  `json:"lastSeen"`
}

// UpdateDeviceRequest represents rule/nickname updates from the UI.
type UpdateDeviceRequest struct {
	Nickname          *string `json:"nickname,omitempty"`
	DownloadLimitKBps *int64  `json:"downloadLimitKBps,omitempty"`
	UploadLimitKBps   *int64  `json:"uploadLimitKBps,omitempty"`
	Blocked           *bool   `json:"blocked,omitempty"`
}

type ruleState struct {
	IP                packet.IPv4
	MAC               packet.MAC
	DownloadLimitKBps int64
	UploadLimitKBps   int64
	Blocked           bool
}

// Engine coordinates packet capture, discovery, ARP redirection, shaping, and profile persistence.
type Engine struct {
	isAdmin      bool
	exePath      string
	driverInfo   pcap.DriverInfo
	adapter      pcap.AdapterInfo
	startupError string
	ready        bool

	handle    *pcap.Handle
	scanner   *discovery.Scanner
	spoofer   *arp.Spoofer
	forwarder *shaper.Forwarder
	store     *discovery.Store

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu         sync.RWMutex
	monitorAll bool
	rules      map[string]ruleState // keyed by normalized lowercase MAC
	lastStats  map[packet.IPv4]shaper.TrafficStats

	hostHasSample bool
	hostLastIn    uint32
	hostLastOut   uint32
	hostTotalDown uint64
	hostTotalUp   uint64
}

// Start initializes driver, adapter, capture handle, background loops, and initial LAN scan.
// If Npcap/WinPcap or Admin rights are missing, it starts in degraded diagnostic mode so the UI can explain how to fix it.
func Start(ifaceHint, configPath string, enableMonitorAll bool) *Engine {
	ctx, cancel := context.WithCancel(context.Background())
	exePath, _ := os.Executable()
	e := &Engine{
		isAdmin:   pcap.IsAdmin(),
		exePath:   exePath,
		ctx:       ctx,
		cancel:    cancel,
		rules:     make(map[string]ruleState),
		lastStats: make(map[packet.IPv4]shaper.TrafficStats),
	}

	store, _ := discovery.NewStore(configPath)
	e.store = store

	drv, info := pcap.LoadDriver()
	e.driverInfo = info
	if !info.Available || drv == nil {
		e.startupError = info.Error
		return e
	}

	devs, err := drv.FindAllDevs()
	if err != nil {
		e.startupError = fmt.Sprintf("Failed to enumerate network adapters: %v", err)
		return e
	}

	adapters, err := pcap.DiscoverAdapters(devs)
	if err != nil || len(adapters) == 0 {
		if err != nil {
			e.startupError = fmt.Sprintf("Failed to match active IPv4 adapters: %v", err)
		} else {
			e.startupError = "No active IPv4 Ethernet/Wi-Fi adapters matched the packet driver."
		}
		return e
	}

	selected := adapters[0]
	if ifaceHint != "" {
		hint := strings.ToLower(strings.TrimSpace(ifaceHint))
		found := false
		for _, a := range adapters {
			if strings.Contains(strings.ToLower(a.FriendlyName), hint) ||
				strings.Contains(strings.ToLower(a.Description), hint) ||
				strings.Contains(strings.ToLower(a.LocalIP.String()), hint) {
				selected = a
				found = true
				break
			}
		}
		if !found {
			e.startupError = fmt.Sprintf("Requested interface %q was not found; using %s.", ifaceHint, selected.FriendlyName)
		}
	}
	e.adapter = selected

	if !e.isAdmin {
		e.startupError = "LanShaper must be launched as Administrator to open raw packet capture and manage LAN devices."
		e.scanner = discovery.NewScanner(selected.LocalIP, selected.SubnetMask, selected.LocalMAC, selected.GatewayIP, selected.GatewayMAC, pcap.SendARP, nil)
		e.scanner.SetStore(store)
		return e
	}

	if selected.GatewayIP.IsZero() || selected.GatewayMAC.IsZero() {
		e.startupError = "No default IPv4 gateway detected on the selected adapter."
		e.scanner = discovery.NewScanner(selected.LocalIP, selected.SubnetMask, selected.LocalMAC, selected.GatewayIP, selected.GatewayMAC, pcap.SendARP, nil)
		e.scanner.SetStore(store)
		return e
	}

	bpf := fmt.Sprintf("(arp or ip) and not ether src %s", selected.LocalMAC.String())
	handle, err := drv.Open(selected.PcapName, selected.SubnetMask, bpf)
	if err != nil {
		e.startupError = fmt.Sprintf("Failed to open capture handle on %s: %v", selected.FriendlyName, err)
		e.scanner = discovery.NewScanner(selected.LocalIP, selected.SubnetMask, selected.LocalMAC, selected.GatewayIP, selected.GatewayMAC, pcap.SendARP, nil)
		e.scanner.SetStore(store)
		return e
	}

	e.handle = handle
	e.ready = true
	e.monitorAll = enableMonitorAll
	e.scanner = discovery.NewScanner(selected.LocalIP, selected.SubnetMask, selected.LocalMAC, selected.GatewayIP, selected.GatewayMAC, pcap.SendARP, handle)
	e.scanner.SetStore(store)
	e.spoofer = arp.NewSpoofer(selected.LocalIP, selected.LocalMAC, selected.GatewayIP, selected.GatewayMAC, handle)
	e.forwarder = shaper.NewForwarder(selected.LocalIP, selected.LocalMAC, selected.GatewayIP, selected.GatewayMAC, handle)

	e.scanner.OnDeviceDiscovered = func(rec discovery.HostRecord) {
		e.applyDiscoveredDevice(rec)
	}

	// Prime host NIC octet baseline so first 1s sample reflects real delta.
	if inOct, outOct, err := pcap.GetInterfaceOctets(e.adapter.IfIndex); err == nil {
		e.hostHasSample = true
		e.hostLastIn = inOct
		e.hostLastOut = outOct
	}

	e.wg.Add(4)
	go e.captureLoop()
	go e.statsLoop()
	go func() {
		defer e.wg.Done()
		e.spoofer.Run(e.ctx)
	}()
	go func() {
		defer e.wg.Done()
		discovery.StartMDNSListener(e.ctx, e.scanner.ApplyMDNS)
	}()

	// Initial background LAN discovery scan
	go func() {
		scanCtx, cancelScan := context.WithTimeout(e.ctx, 10*time.Second)
		defer cancelScan()
		_ = e.scanner.Scan(scanCtx)
	}()

	return e
}

func (e *Engine) applyDiscoveredDevice(rec discovery.HostRecord) {
	if !e.ready || rec.IsHost || rec.IsGateway || rec.MAC.IsZero() {
		return
	}
	macKey := rec.MAC.String()

	var savedRule discovery.ProfileRule
	if e.store != nil {
		if activeProf := e.store.ActiveProfile(); activeProf != "" {
			rules := e.store.GetProfileRules(activeProf)
			if r, ok := rules[macKey]; ok && r.IsActive() {
				savedRule = r
			}
		}
	}

	e.mu.Lock()
	if savedRule.IsActive() {
		e.rules[macKey] = ruleState{
			IP:                rec.IP,
			MAC:               rec.MAC,
			DownloadLimitKBps: savedRule.DownloadLimitKBps,
			UploadLimitKBps:   savedRule.UploadLimitKBps,
			Blocked:           savedRule.Blocked,
		}
		e.mu.Unlock()
		e.forwarder.SetPolicy(shaper.DevicePolicy{
			IP:               rec.IP,
			MAC:              rec.MAC,
			DownloadLimitBps: savedRule.DownloadLimitKBps * 1024,
			UploadLimitBps:   savedRule.UploadLimitKBps * 1024,
			Blocked:          savedRule.Blocked,
		})
		e.spoofer.SetTarget(rec.IP, rec.MAC)
		return
	}

	_, hasRule := e.rules[macKey]
	mon := e.monitorAll
	e.mu.Unlock()

	if !hasRule && mon {
		e.forwarder.SetPolicy(shaper.DevicePolicy{
			IP:          rec.IP,
			MAC:         rec.MAC,
			MonitorOnly: true,
		})
		e.spoofer.SetTarget(rec.IP, rec.MAC)
	}
}

func (e *Engine) reconcileAllDevices() {
	if !e.ready || e.scanner == nil {
		return
	}

	var profRules map[string]discovery.ProfileRule
	if e.store != nil {
		profRules = e.store.GetProfileRules(e.store.ActiveProfile())
	}

	records := e.scanner.Snapshot()

	e.mu.Lock()
	e.rules = make(map[string]ruleState)
	mon := e.monitorAll
	for _, rec := range records {
		if rec.IsHost || rec.IsGateway || rec.MAC.IsZero() {
			continue
		}
		if r, ok := profRules[rec.MAC.String()]; ok && r.IsActive() {
			e.rules[rec.MAC.String()] = ruleState{
				IP:                rec.IP,
				MAC:               rec.MAC,
				DownloadLimitKBps: r.DownloadLimitKBps,
				UploadLimitKBps:   r.UploadLimitKBps,
				Blocked:           r.Blocked,
			}
		}
	}
	e.mu.Unlock()

	for _, rec := range records {
		if rec.IsHost || rec.IsGateway || rec.MAC.IsZero() {
			continue
		}
		r, hasRule := profRules[rec.MAC.String()]
		if hasRule && r.IsActive() {
			e.forwarder.SetPolicy(shaper.DevicePolicy{
				IP:               rec.IP,
				MAC:              rec.MAC,
				DownloadLimitBps: r.DownloadLimitKBps * 1024,
				UploadLimitBps:   r.UploadLimitKBps * 1024,
				Blocked:          r.Blocked,
			})
			e.spoofer.SetTarget(rec.IP, rec.MAC)
		} else if mon {
			e.forwarder.SetPolicy(shaper.DevicePolicy{
				IP:          rec.IP,
				MAC:         rec.MAC,
				MonitorOnly: true,
			})
			e.spoofer.SetTarget(rec.IP, rec.MAC)
		} else {
			e.forwarder.SetPolicy(shaper.DevicePolicy{
				IP:  rec.IP,
				MAC: rec.MAC,
			})
			e.spoofer.RemoveTarget(rec.IP)
		}
	}
}

func (e *Engine) captureLoop() {
	defer e.wg.Done()
	for {
		if e.ctx.Err() != nil {
			return
		}
		frame, ok, err := e.handle.ReadPacket()
		if err != nil {
			return
		}
		if !ok || len(frame) == 0 {
			continue
		}
		if len(frame) >= packet.EthHeaderLen {
			if frame[12] == 0x08 && frame[13] == 0x06 {
				e.scanner.ObserveARP(frame)
			} else if frame[12] == 0x08 && frame[13] == 0x00 {
				if len(frame) >= 24 && frame[23] == 17 {
					e.scanner.ObserveDHCP(frame)
				}
				e.forwarder.HandleFrame(frame)
			}
		}
	}
}

func (e *Engine) statsLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	lastTick := time.Now()
	for {
		select {
		case <-e.ctx.Done():
			return
		case now := <-ticker.C:
			elapsed := now.Sub(lastTick).Seconds()
			if elapsed <= 0 {
				elapsed = 1
			}
			lastTick = now
			stats, relayedDown, relayedUp := e.forwarder.SampleRates(elapsed)
			relayedTotal := relayedDown + relayedUp

			if inOct, outOct, err := pcap.GetInterfaceOctets(e.adapter.IfIndex); err == nil {
				if !e.hostHasSample {
					e.hostHasSample = true
					e.hostLastIn = inOct
					e.hostLastOut = outOct
				} else {
					inDelta := uint64(inOct - e.hostLastIn)
					outDelta := uint64(outOct - e.hostLastOut)
					e.hostLastIn = inOct
					e.hostLastOut = outOct

					var hostDownDelta, hostUpDelta uint64
					if inDelta > relayedTotal {
						hostDownDelta = inDelta - relayedTotal
					}
					if outDelta > relayedTotal {
						hostUpDelta = outDelta - relayedTotal
					}
					e.hostTotalDown += hostDownDelta
					e.hostTotalUp += hostUpDelta

					stats[e.adapter.LocalIP] = shaper.TrafficStats{
						DownloadBps:    float64(hostDownDelta) / elapsed,
						UploadBps:      float64(hostUpDelta) / elapsed,
						TotalDownBytes: e.hostTotalDown,
						TotalUpBytes:   e.hostTotalUp,
					}
				}
			}

			e.mu.Lock()
			e.lastStats = stats
			e.mu.Unlock()
		}
	}
}

// Status returns current engine/driver health, active profile, and adapter info.
func (e *Engine) Status() StatusDTO {
	e.mu.RLock()
	activeRules := len(e.rules)
	mon := e.monitorAll
	e.mu.RUnlock()

	scanning := false
	if e.scanner != nil {
		scanning = e.scanner.IsScanning()
	}

	var activeProf string
	var profiles []discovery.ProfileSummary
	if e.store != nil {
		activeProf = e.store.ActiveProfile()
		profiles = e.store.ListProfiles()
	}

	return StatusDTO{
		Ready:           e.ready,
		IsAdmin:         e.isAdmin,
		MonitoringAll:   mon,
		AutoStart:       IsAutoStartEnabled(),
		ActiveProfile:   activeProf,
		Profiles:        profiles,
		Driver:          e.driverInfo,
		AdapterName:     e.adapter.FriendlyName,
		AdapterDesc:     e.adapter.Description,
		LocalIP:         e.adapter.LocalIP.String(),
		LocalMAC:        e.adapter.LocalMAC.String(),
		GatewayIP:       e.adapter.GatewayIP.String(),
		GatewayMAC:      e.adapter.GatewayMAC.String(),
		CIDR:            e.adapter.CIDR,
		ActiveRuleCount: activeRules,
		Scanning:        scanning,
		StartupError:    e.startupError,
	}
}

// Devices returns the current list of discovered LAN devices merged with identity, live stats, and saved names.
func (e *Engine) Devices() []DeviceDTO {
	if e.scanner == nil {
		return []DeviceDTO{}
	}
	records := e.scanner.Snapshot()

	e.mu.RLock()
	rulesCopy := make(map[string]ruleState, len(e.rules))
	for k, v := range e.rules {
		rulesCopy[k] = v
	}
	statsCopy := make(map[packet.IPv4]shaper.TrafficStats, len(e.lastStats))
	for k, v := range e.lastStats {
		statsCopy[k] = v
	}
	e.mu.RUnlock()

	out := make([]DeviceDTO, 0, len(records))
	for _, r := range records {
		macStr := r.MAC.String()
		dto := DeviceDTO{
			IP:         r.IP.String(),
			MAC:        macStr,
			Vendor:     r.Vendor,
			Hostname:   r.Hostname,
			DeviceType: r.DeviceType,
			Model:      r.Model,
			IsHost:     r.IsHost,
			IsGateway:  r.IsGateway,
			LastSeen:   r.LastSeen.Format(time.RFC3339),
		}
		if e.store != nil {
			if saved, ok := e.store.Get(macStr); ok {
				dto.Nickname = saved.Nickname
			}
		}
		if rule, ok := rulesCopy[macStr]; ok {
			dto.DownloadLimitKBps = rule.DownloadLimitKBps
			dto.UploadLimitKBps = rule.UploadLimitKBps
			dto.Blocked = rule.Blocked
		}
		if st, ok := statsCopy[r.IP]; ok {
			dto.DownloadBps = st.DownloadBps
			dto.UploadBps = st.UploadBps
			dto.TotalDownBytes = st.TotalDownBytes
			dto.TotalUpBytes = st.TotalUpBytes
			dto.DroppedPackets = st.DroppedPackets
		}
		out = append(out, dto)
	}
	return out
}

// SwitchProfile switches the active profile and reconciles all connected devices immediately.
func (e *Engine) SwitchProfile(name string) error {
	if e.store == nil {
		return fmt.Errorf("profile store unavailable")
	}
	if err := e.store.SetActiveProfile(name); err != nil {
		return err
	}
	e.reconcileAllDevices()
	return nil
}

// CreateProfile creates a new saved profile and optionally activates it.
func (e *Engine) CreateProfile(name string, activate bool) error {
	if e.store == nil {
		return fmt.Errorf("profile store unavailable")
	}
	if err := e.store.CreateProfile(name); err != nil {
		return err
	}
	if activate {
		if err := e.store.SetActiveProfile(strings.TrimSpace(name)); err != nil {
			return err
		}
		e.reconcileAllDevices()
	}
	return nil
}

// DeleteProfile deletes a non-Default profile and reconciles devices if the active profile changed.
func (e *Engine) DeleteProfile(name string) error {
	if e.store == nil {
		return fmt.Errorf("profile store unavailable")
	}
	prevActive := e.store.ActiveProfile()
	if err := e.store.DeleteProfile(name); err != nil {
		return err
	}
	if e.store.ActiveProfile() != prevActive {
		e.reconcileAllDevices()
	}
	return nil
}

// SetAutoStart toggles Windows logon auto-start (minimized to tray, elevated).
func (e *Engine) SetAutoStart(enabled bool) error {
	if enabled && !e.isAdmin {
		return fmt.Errorf("Launch as Administrator once to enable Start with Windows")
	}
	return SetAutoStart(enabled, e.exePath)
}

// SetMonitorAll enables or disables passthrough live speed monitoring for all non-limited LAN devices.
func (e *Engine) SetMonitorAll(enabled bool) error {
	if !e.ready {
		return fmt.Errorf("monitoring unavailable: %s", e.startupError)
	}
	e.mu.Lock()
	e.monitorAll = enabled
	e.mu.Unlock()
	e.reconcileAllDevices()
	return nil
}

// TriggerScan starts an asynchronous subnet discovery scan.
func (e *Engine) TriggerScan() error {
	if e.scanner == nil {
		return fmt.Errorf("scanner unavailable: %s", e.startupError)
	}
	go func() {
		scanCtx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
		defer cancel()
		_ = e.scanner.Scan(scanCtx)
	}()
	return nil
}

// UpdateDevice updates a device's nickname and/or shaping/blocking rules, persisting rules to the active profile.
func (e *Engine) UpdateDevice(macStr string, req UpdateDeviceRequest) error {
	normMAC := discovery.NormalizeMACKey(macStr)
	mac, err := packet.ParseMAC(normMAC)
	if err != nil {
		return fmt.Errorf("invalid MAC %q", macStr)
	}
	if e.scanner == nil {
		return fmt.Errorf("engine is not initialized: %s", e.startupError)
	}

	var targetRec *discovery.HostRecord
	for _, r := range e.scanner.Snapshot() {
		if r.MAC == mac {
			cp := r
			targetRec = &cp
			break
		}
	}
	if targetRec == nil {
		return fmt.Errorf("device %s not found", normMAC)
	}

	if req.Nickname != nil && e.store != nil {
		saved, _ := e.store.Get(normMAC)
		saved.Nickname = strings.TrimSpace(*req.Nickname)
		if err := e.store.Upsert(normMAC, saved); err != nil {
			return fmt.Errorf("failed saving nickname: %w", err)
		}
	}

	wantsTrafficControl := req.DownloadLimitKBps != nil || req.UploadLimitKBps != nil || req.Blocked != nil
	if !wantsTrafficControl {
		return nil
	}
	if !e.ready {
		return fmt.Errorf("traffic control unavailable: %s", e.startupError)
	}
	if targetRec.IsGateway {
		return fmt.Errorf("cannot throttle or block the gateway")
	}
	if targetRec.IsHost {
		return fmt.Errorf("cannot throttle or block this PC")
	}

	e.mu.Lock()
	cur := e.rules[normMAC]
	cur.IP = targetRec.IP
	cur.MAC = targetRec.MAC
	if req.DownloadLimitKBps != nil {
		dl := *req.DownloadLimitKBps
		if dl < 0 {
			dl = 0
		}
		cur.DownloadLimitKBps = dl
	}
	if req.UploadLimitKBps != nil {
		ul := *req.UploadLimitKBps
		if ul < 0 {
			ul = 0
		}
		cur.UploadLimitKBps = ul
	}
	if req.Blocked != nil {
		cur.Blocked = *req.Blocked
	}

	activeRule := cur.Blocked || cur.DownloadLimitKBps > 0 || cur.UploadLimitKBps > 0
	if activeRule {
		e.rules[normMAC] = cur
	} else {
		delete(e.rules, normMAC)
	}
	keepMonitored := e.monitorAll
	e.mu.Unlock()

	if e.store != nil {
		prof := e.store.ActiveProfile()
		if prof == "" && activeRule {
			// If profiles were paused via Restore All, auto-reactivate Default when a new rule is applied.
			_ = e.store.SetActiveProfile("Default")
			prof = e.store.ActiveProfile()
		}
		if prof != "" {
			_ = e.store.SetProfileRule(prof, normMAC, discovery.ProfileRule{
				DownloadLimitKBps: cur.DownloadLimitKBps,
				UploadLimitKBps:   cur.UploadLimitKBps,
				Blocked:           cur.Blocked,
			})
		}
	}

	e.forwarder.SetPolicy(shaper.DevicePolicy{
		IP:               cur.IP,
		MAC:              cur.MAC,
		DownloadLimitBps: cur.DownloadLimitKBps * 1024,
		UploadLimitBps:   cur.UploadLimitKBps * 1024,
		Blocked:          cur.Blocked,
		MonitorOnly:      !activeRule && keepMonitored,
	})

	if activeRule || keepMonitored {
		e.spoofer.SetTarget(cur.IP, cur.MAC)
	} else {
		e.spoofer.RemoveTarget(cur.IP)
	}
	return nil
}

// RestoreAll pauses active profile enforcement (without deleting saved profiles), disables Monitor All,
// and sends restorative ARP bursts for all targeted devices.
func (e *Engine) RestoreAll() error {
	e.mu.Lock()
	e.monitorAll = false
	e.rules = make(map[string]ruleState)
	e.mu.Unlock()

	if e.store != nil {
		_ = e.store.SetActiveProfile("")
	}
	if e.forwarder != nil {
		e.forwarder.RemoveAll()
	}
	if e.spoofer != nil {
		e.spoofer.RestoreAll()
	}
	return nil
}

// Close stops forwarding/monitoring and sends restorative ARP bursts (without erasing the saved active profile!).
func (e *Engine) Close() error {
	e.mu.Lock()
	e.monitorAll = false
	e.rules = make(map[string]ruleState)
	e.mu.Unlock()

	if e.forwarder != nil {
		e.forwarder.RemoveAll()
	}
	if e.spoofer != nil {
		e.spoofer.RestoreAll()
	}
	e.cancel()
	if e.handle != nil {
		e.handle.BreakLoop()
	}
	e.wg.Wait()
	if e.handle != nil {
		e.handle.Close()
	}
	return nil
}
