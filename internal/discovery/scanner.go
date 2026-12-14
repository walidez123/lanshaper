package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"lanshaper/internal/packet"
)

// ARPResolver resolves a LAN IPv4 address to a MAC address (e.g. Windows SendARP).
type ARPResolver func(dstIP, srcIP packet.IPv4) (packet.MAC, error)

// RawSender sends raw Ethernet frames (optional for active ARP broadcasts).
type RawSender interface {
	SendPacket(data []byte) error
}

// HostRecord holds discovered identity metadata for a LAN IPv4 endpoint.
type HostRecord struct {
	IP              packet.IPv4
	MAC             packet.MAC
	Vendor          string
	Hostname        string
	DeviceType      string
	Model           string
	DHCPHostname    string
	DHCPVendorClass string
	FriendlyName    string
	ServiceHint     string
	DeviceTypeURI   string
	ServerHeader    string
	IsHost          bool
	IsGateway       bool
	LastSeen        time.Time
}

// Scanner discovers and tracks LAN devices via active ARP sweeps, passive ARP/DHCP observation,
// NetBIOS, mDNS, and SSDP/UPnP probing.
type Scanner struct {
	localIP    packet.IPv4
	subnetMask packet.IPv4
	localMAC   packet.MAC
	gatewayIP  packet.IPv4
	gatewayMAC packet.MAC
	resolve    ARPResolver
	sender     RawSender
	store      *Store

	OnDeviceDiscovered func(HostRecord)

	mu       sync.RWMutex
	devices  map[packet.IPv4]*HostRecord
	scanning bool
}

// NewScanner creates a Scanner for the given local adapter and gateway.
func NewScanner(localIP, subnetMask packet.IPv4, localMAC packet.MAC, gatewayIP packet.IPv4, gatewayMAC packet.MAC, resolve ARPResolver, sender RawSender) *Scanner {
	s := &Scanner{
		localIP:    localIP,
		subnetMask: subnetMask,
		localMAC:   localMAC,
		gatewayIP:  gatewayIP,
		gatewayMAC: gatewayMAC,
		resolve:    resolve,
		sender:     sender,
		devices:    make(map[packet.IPv4]*HostRecord),
	}
	now := time.Now()
	if !localIP.IsZero() && !localMAC.IsZero() {
		rec := &HostRecord{
			IP:       localIP,
			MAC:      localMAC,
			Vendor:   LookupVendor(localMAC),
			Hostname: "This PC",
			IsHost:   true,
			LastSeen: now,
		}
		rec.DeviceType, rec.Model = ClassifyDevice(*rec)
		s.devices[localIP] = rec
	}
	if !gatewayIP.IsZero() && !gatewayMAC.IsZero() {
		rec := &HostRecord{
			IP:        gatewayIP,
			MAC:       gatewayMAC,
			Vendor:    LookupVendor(gatewayMAC),
			Hostname:  "Router / Gateway",
			IsGateway: true,
			LastSeen:  now,
		}
		rec.DeviceType, rec.Model = ClassifyDevice(*rec)
		s.devices[gatewayIP] = rec
	}
	return s
}

// SetStore attaches an optional Store so discovered DHCP/model/type metadata is loaded and persisted by MAC.
func (s *Scanner) SetStore(st *Store) {
	s.mu.Lock()
	s.store = st
	s.mu.Unlock()
}

// IsScanning reports whether an active subnet scan is currently running.
func (s *Scanner) IsScanning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.scanning
}

// ObserveARP passively records devices seen in captured ARP frames.
func (s *Scanner) ObserveARP(frame []byte) {
	op, senderMAC, senderIP, _, _, ok := packet.ParseARP(frame)
	if !ok || senderIP.IsZero() || senderMAC.IsZero() {
		return
	}
	if op != packet.ARPOpRequest && op != packet.ARPOpReply {
		return
	}
	// Ignore our own host MAC echoing spoofed IPs.
	if senderMAC == s.localMAC && senderIP != s.localIP {
		return
	}
	// Ignore spoofed gateway MAC changes from passive frames if we already know gateway MAC.
	if senderIP == s.gatewayIP && !s.gatewayMAC.IsZero() && senderMAC != s.gatewayMAC {
		return
	}
	s.upsertDevice(senderIP, senderMAC)
}

// ObserveDHCP passively extracts Option 12 hostname & Option 60 vendor class from DHCP frames.
func (s *Scanner) ObserveDHCP(frame []byte) {
	info, ok := ParseDHCP(frame)
	if !ok {
		return
	}

	s.mu.Lock()
	var target *HostRecord
	if !info.IP.IsZero() {
		target = s.devices[info.IP]
	}
	if target == nil {
		for _, rec := range s.devices {
			if rec.MAC == info.MAC {
				target = rec
				break
			}
		}
	}
	if target == nil && !info.IP.IsZero() {
		target = &HostRecord{
			IP:       info.IP,
			MAC:      info.MAC,
			Vendor:   LookupVendor(info.MAC),
			LastSeen: time.Now(),
		}
		s.devices[info.IP] = target
	}
	if target != nil {
		if info.Hostname != "" {
			target.DHCPHostname = info.Hostname
		}
		if info.VendorClass != "" {
			target.DHCPVendorClass = info.VendorClass
		}
		target.DeviceType, target.Model = ClassifyDevice(*target)
		s.persistIdentityLocked(target)
	} else if s.store != nil {
		// Persist by MAC even if device hasn't acquired/assigned IP in map yet.
		saved, _ := s.store.Get(info.MAC.String())
		if info.Hostname != "" {
			saved.DHCPHostname = info.Hostname
		}
		if info.VendorClass != "" {
			saved.DHCPVendorClass = info.VendorClass
		}
		temp := HostRecord{
			MAC:             info.MAC,
			Vendor:          LookupVendor(info.MAC),
			DHCPHostname:    saved.DHCPHostname,
			DHCPVendorClass: saved.DHCPVendorClass,
		}
		saved.DetectedType, saved.DetectedModel = ClassifyDevice(temp)
		_ = s.store.Upsert(info.MAC.String(), saved)
	}
	s.mu.Unlock()
}

// ApplyMDNS enriches a discovered device using mDNS response metadata.
func (s *Scanner) ApplyMDNS(info MDNSInfo) {
	if info.IP.IsZero() {
		return
	}
	s.mu.Lock()
	rec, ok := s.devices[info.IP]
	if ok {
		if info.Hostname != "" && (rec.Hostname == "" || (!rec.IsHost && !rec.IsGateway)) {
			rec.Hostname = info.Hostname
		}
		if info.Model != "" {
			rec.Model = info.Model
		}
		if info.FriendlyName != "" {
			rec.FriendlyName = info.FriendlyName
		}
		if info.ServiceHint != "" {
			rec.ServiceHint = info.ServiceHint
		}
		rec.DeviceType, rec.Model = ClassifyDevice(*rec)
		s.persistIdentityLocked(rec)
	}
	s.mu.Unlock()
}

// ApplySSDP enriches a discovered device using SSDP/UPnP response metadata.
func (s *Scanner) ApplySSDP(info SSDPInfo) {
	if info.IP.IsZero() {
		return
	}
	s.mu.Lock()
	rec, ok := s.devices[info.IP]
	if ok {
		if info.Manufacturer != "" && (rec.Vendor == "" || rec.Vendor == "Unknown Vendor" || rec.Vendor == "Randomized MAC") {
			rec.Vendor = info.Manufacturer
		}
		if info.ModelName != "" {
			rec.Model = info.ModelName
		}
		if info.FriendlyName != "" {
			rec.FriendlyName = info.FriendlyName
		}
		if info.DeviceTypeURI != "" {
			rec.DeviceTypeURI = info.DeviceTypeURI
		}
		if info.ServerHeader != "" {
			rec.ServerHeader = info.ServerHeader
		}
		rec.DeviceType, rec.Model = ClassifyDevice(*rec)
		s.persistIdentityLocked(rec)
	}
	s.mu.Unlock()
}

func (s *Scanner) persistIdentityLocked(rec *HostRecord) {
	if s.store == nil || rec.MAC.IsZero() || rec.IsHost || rec.IsGateway {
		return
	}
	macKey := rec.MAC.String()
	saved, _ := s.store.Get(macKey)
	changed := false
	if rec.DHCPHostname != "" && saved.DHCPHostname != rec.DHCPHostname {
		saved.DHCPHostname = rec.DHCPHostname
		changed = true
	}
	if rec.DHCPVendorClass != "" && saved.DHCPVendorClass != rec.DHCPVendorClass {
		saved.DHCPVendorClass = rec.DHCPVendorClass
		changed = true
	}
	if rec.Model != "" && saved.DetectedModel != rec.Model {
		saved.DetectedModel = rec.Model
		changed = true
	}
	if rec.DeviceType != "" && saved.DetectedType != rec.DeviceType {
		saved.DetectedType = rec.DeviceType
		changed = true
	}
	if changed {
		_ = s.store.Upsert(macKey, saved)
	}
}

func (s *Scanner) upsertDevice(ip packet.IPv4, mac packet.MAC) {
	now := time.Now()
	s.mu.Lock()
	rec, exists := s.devices[ip]
	if exists {
		if rec.MAC != mac && !rec.IsHost && !rec.IsGateway {
			rec.MAC = mac
			rec.Vendor = LookupVendor(mac)
			rec.DeviceType, rec.Model = ClassifyDevice(*rec)
		}
		rec.LastSeen = now
		s.mu.Unlock()
		return
	}

	rec = &HostRecord{
		IP:        ip,
		MAC:       mac,
		Vendor:    LookupVendor(mac),
		IsHost:    ip == s.localIP,
		IsGateway: ip == s.gatewayIP,
		LastSeen:  now,
	}
	if s.store != nil {
		if saved, ok := s.store.Get(mac.String()); ok {
			rec.DHCPHostname = saved.DHCPHostname
			rec.DHCPVendorClass = saved.DHCPVendorClass
			if saved.DetectedModel != "" {
				rec.Model = saved.DetectedModel
			}
			if saved.DetectedType != "" {
				rec.DeviceType = saved.DetectedType
			}
		}
	}
	rec.DeviceType, rec.Model = ClassifyDevice(*rec)
	s.devices[ip] = rec
	copyRec := *rec
	cb := s.OnDeviceDiscovered
	s.mu.Unlock()

	if cb != nil {
		cb(copyRec)
	}

	// Resolve reverse DNS + NetBIOS asynchronously without blocking caller.
	go s.resolveHostname(ip)
	if !copyRec.IsHost && !copyRec.IsGateway {
		go s.resolveNetBIOS(ip)
	}
}

func (s *Scanner) resolveHostname(ip packet.IPv4) {
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()

	r := &net.Resolver{}
	names, err := r.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return
	}
	name := strings.TrimSuffix(names[0], ".")
	if name == "" {
		return
	}
	s.mu.Lock()
	if rec, ok := s.devices[ip]; ok && rec.Hostname == "" {
		rec.Hostname = name
		rec.DeviceType, rec.Model = ClassifyDevice(*rec)
	}
	s.mu.Unlock()
}

func (s *Scanner) resolveNetBIOS(ip packet.IPv4) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	name := QueryNetBIOS(ctx, ip)
	if name == "" {
		return
	}
	s.mu.Lock()
	if rec, ok := s.devices[ip]; ok && !rec.IsHost && !rec.IsGateway {
		if rec.Hostname == "" {
			rec.Hostname = name
		}
		if rec.DeviceType == "Device" {
			rec.DeviceType = "PC"
		}
		rec.DeviceType, rec.Model = ClassifyDevice(*rec)
		s.persistIdentityLocked(rec)
	}
	s.mu.Unlock()
}

// Snapshot returns a sorted copy of all discovered devices.
func (s *Scanner) Snapshot() []HostRecord {
	s.mu.RLock()
	out := make([]HostRecord, 0, len(s.devices))
	for _, rec := range s.devices {
		out = append(out, *rec)
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].IsGateway != out[j].IsGateway {
			return out[i].IsGateway
		}
		if out[i].IsHost != out[j].IsHost {
			return out[i].IsHost
		}
		return binary.BigEndian.Uint32(out[i].IP[:]) < binary.BigEndian.Uint32(out[j].IP[:])
	})
	return out
}

// Scan probes all host IPv4 addresses in the local subnet (capped at /24 = 254 hosts)
// while simultaneously running active mDNS and SSDP device-model probes.
func (s *Scanner) Scan(ctx context.Context) error {
	s.mu.Lock()
	if s.scanning {
		s.mu.Unlock()
		return nil
	}
	s.scanning = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.scanning = false
		s.mu.Unlock()
	}()

	var probeWG sync.WaitGroup
	probeWG.Add(2)
	go func() {
		defer probeWG.Done()
		ProbeMDNS(ctx, s.ApplyMDNS)
	}()
	go func() {
		defer probeWG.Done()
		ProbeSSDP(ctx, s.ApplySSDP)
	}()

	hosts := SubnetHosts(s.localIP, s.subnetMask)
	if len(hosts) > 0 {
		// Send paced raw ARP broadcast probes if raw sender is available.
		if s.sender != nil && !s.localMAC.IsZero() {
			go func() {
				for _, ip := range hosts {
					if ctx.Err() != nil {
						return
					}
					if ip == s.localIP {
						continue
					}
					_ = s.sender.SendPacket(packet.BuildARPRequest(s.localMAC, s.localIP, ip))
					select {
					case <-ctx.Done():
						return
					case <-time.After(2 * time.Millisecond):
					}
				}
			}()
		}

		if s.resolve != nil {
			jobs := make(chan packet.IPv4, len(hosts))
			for _, ip := range hosts {
				jobs <- ip
			}
			close(jobs)

			const workers = 32
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for ip := range jobs {
						if ctx.Err() != nil {
							return
						}
						if ip == s.localIP {
							continue
						}
						mac, err := s.resolve(ip, s.localIP)
						if err == nil && !mac.IsZero() {
							s.upsertDevice(ip, mac)
						}
					}
				}()
			}
			wg.Wait()
		}
	}

	probeWG.Wait()
	return nil
}

// SubnetHosts computes candidate host IPv4 addresses around localIP, capped to a /24 block.
func SubnetHosts(localIP, mask packet.IPv4) []packet.IPv4 {
	if localIP.IsZero() {
		return nil
	}
	ipVal := binary.BigEndian.Uint32(localIP[:])
	maskVal := binary.BigEndian.Uint32(mask[:])
	// Cap to /24 (254 hosts) so large enterprise masks never scan 65k+ addresses.
	const slash24 = uint32(0xFFFFFF00)
	if maskVal == 0 || maskVal < slash24 {
		maskVal = slash24
	}

	netAddr := ipVal & maskVal
	bcast := netAddr | ^maskVal
	if bcast <= netAddr+1 {
		return nil
	}

	hosts := make([]packet.IPv4, 0, bcast-netAddr-1)
	for cur := netAddr + 1; cur < bcast; cur++ {
		var ip packet.IPv4
		binary.BigEndian.PutUint32(ip[:], cur)
		hosts = append(hosts, ip)
	}
	return hosts
}
