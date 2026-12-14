package shaper

import (
	"context"
	"sync"
	"sync/atomic"

	"lanshaper/internal/packet"
)

const queueCapacity = 64

// PacketSender sends Ethernet frames onto the wire.
type PacketSender interface {
	SendPacket(data []byte) error
}

// DevicePolicy defines bandwidth limits, monitor passthrough, and block state for a single LAN IPv4 target.
type DevicePolicy struct {
	IP               packet.IPv4
	MAC              packet.MAC
	DownloadLimitBps int64 // <= 0 means unlimited
	UploadLimitBps   int64 // <= 0 means unlimited
	Blocked          bool
	MonitorOnly      bool
}

// TrafficStats holds sampled throughput and cumulative counters for one target.
type TrafficStats struct {
	DownloadBps    float64
	UploadBps      float64
	TotalDownBytes uint64
	TotalUpBytes   uint64
	DroppedPackets uint64
}

type managedTarget struct {
	ip               packet.IPv4
	mac              packet.MAC
	blocked          atomic.Bool
	downloadLimitBps atomic.Int64
	uploadLimitBps   atomic.Int64

	dlBucket *TokenBucket
	ulBucket *TokenBucket
	dlQueue  chan []byte
	ulQueue  chan []byte

	cancel context.CancelFunc
	wg     sync.WaitGroup

	downBytes      atomic.Uint64
	upBytes        atomic.Uint64
	droppedPackets atomic.Uint64
	lastDownSample uint64
	lastUpSample   uint64
}

// Forwarder routes, meters, and shapes intercepted IPv4 frames for active targets.
type Forwarder struct {
	hostIP     packet.IPv4
	hostMAC    packet.MAC
	gatewayIP  packet.IPv4
	gatewayMAC packet.MAC
	sender     PacketSender

	mu      sync.RWMutex
	targets map[packet.IPv4]*managedTarget
}

// NewForwarder constructs a Forwarder for the given host and gateway endpoints.
func NewForwarder(hostIP packet.IPv4, hostMAC packet.MAC, gatewayIP packet.IPv4, gatewayMAC packet.MAC, sender PacketSender) *Forwarder {
	return &Forwarder{
		hostIP:     hostIP,
		hostMAC:    hostMAC,
		gatewayIP:  gatewayIP,
		gatewayMAC: gatewayMAC,
		sender:     sender,
		targets:    make(map[packet.IPv4]*managedTarget),
	}
}

// SetPolicy installs, updates, or clears shaping/monitoring/blocking policy for a target device.
func (f *Forwarder) SetPolicy(p DevicePolicy) {
	if p.IP == f.hostIP || p.IP == f.gatewayIP || p.MAC == f.hostMAC || p.MAC == f.gatewayMAC {
		return
	}

	active := p.Blocked || p.DownloadLimitBps > 0 || p.UploadLimitBps > 0 || p.MonitorOnly

	f.mu.Lock()
	existing, exists := f.targets[p.IP]
	if !active {
		if exists {
			delete(f.targets, p.IP)
		}
		f.mu.Unlock()
		if exists {
			existing.stop()
		}
		return
	}

	if exists && existing.mac == p.MAC {
		existing.blocked.Store(p.Blocked)
		existing.downloadLimitBps.Store(p.DownloadLimitBps)
		existing.uploadLimitBps.Store(p.UploadLimitBps)
		existing.dlBucket.SetRate(p.DownloadLimitBps)
		existing.ulBucket.SetRate(p.UploadLimitBps)
		f.mu.Unlock()
		return
	}

	if exists {
		delete(f.targets, p.IP)
		existing.stop()
	}

	ctx, cancel := context.WithCancel(context.Background())
	t := &managedTarget{
		ip:       p.IP,
		mac:      p.MAC,
		dlBucket: NewTokenBucket(p.DownloadLimitBps),
		ulBucket: NewTokenBucket(p.UploadLimitBps),
		dlQueue:  make(chan []byte, queueCapacity),
		ulQueue:  make(chan []byte, queueCapacity),
		cancel:   cancel,
	}
	t.blocked.Store(p.Blocked)
	t.downloadLimitBps.Store(p.DownloadLimitBps)
	t.uploadLimitBps.Store(p.UploadLimitBps)

	t.wg.Add(2)
	go f.drainQueue(ctx, t, t.dlQueue, t.dlBucket, true)
	go f.drainQueue(ctx, t, t.ulQueue, t.ulBucket, false)

	f.targets[p.IP] = t
	f.mu.Unlock()
}

// RemoveAll stops all managed target drainers and clears all policies.
func (f *Forwarder) RemoveAll() {
	f.mu.Lock()
	old := f.targets
	f.targets = make(map[packet.IPv4]*managedTarget)
	f.mu.Unlock()

	for _, t := range old {
		t.stop()
	}
}

func (t *managedTarget) stop() {
	t.cancel()
	t.wg.Wait()
}

func (f *Forwarder) drainQueue(ctx context.Context, t *managedTarget, q chan []byte, bucket *TokenBucket, isDownload bool) {
	defer t.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case pkt := <-q:
			if t.blocked.Load() {
				continue
			}
			if !bucket.Wait(ctx, len(pkt)) {
				return
			}
			if t.blocked.Load() {
				continue
			}
			if err := f.sender.SendPacket(pkt); err == nil {
				if isDownload {
					t.downBytes.Add(uint64(len(pkt)))
				} else {
					t.upBytes.Add(uint64(len(pkt)))
				}
			}
		}
	}
}

// HandleFrame inspects a captured Ethernet frame and forwards, shapes, or drops it if it belongs to a managed target.
func (f *Forwarder) HandleFrame(raw []byte) {
	ethDst, ethSrc, srcIP, dstIP, ok := packet.ParseIPv4Meta(raw)
	if !ok {
		return
	}
	// Never process frames originated by us or not addressed to our NIC.
	if ethSrc == f.hostMAC || ethDst != f.hostMAC {
		return
	}
	// Never intercept traffic destined to or sourced from this PC itself.
	if srcIP == f.hostIP || dstIP == f.hostIP {
		return
	}

	f.mu.RLock()
	if len(f.targets) == 0 {
		f.mu.RUnlock()
		return
	}
	// Check upload first (client -> internet/gateway)
	if t, ok := f.targets[srcIP]; ok && ethSrc == t.mac {
		f.mu.RUnlock()
		if t.blocked.Load() {
			return
		}
		pkt := make([]byte, len(raw))
		copy(pkt, raw)
		packet.RewriteEthMACs(pkt, f.gatewayMAC, f.hostMAC)
		if t.uploadLimitBps.Load() > 0 {
			select {
			case t.ulQueue <- pkt:
			default:
				t.droppedPackets.Add(1)
			}
		} else {
			if err := f.sender.SendPacket(pkt); err == nil {
				t.upBytes.Add(uint64(len(pkt)))
			}
		}
		return
	}

	// Check download (gateway -> client)
	if t, ok := f.targets[dstIP]; ok && ethSrc == f.gatewayMAC {
		f.mu.RUnlock()
		if t.blocked.Load() {
			return
		}
		pkt := make([]byte, len(raw))
		copy(pkt, raw)
		packet.RewriteEthMACs(pkt, t.mac, f.hostMAC)
		if t.downloadLimitBps.Load() > 0 {
			select {
			case t.dlQueue <- pkt:
			default:
				t.droppedPackets.Add(1)
			}
		} else {
			if err := f.sender.SendPacket(pkt); err == nil {
				t.downBytes.Add(uint64(len(pkt)))
			}
		}
		return
	}
	f.mu.RUnlock()
}

// SampleRates computes download/upload bytes/sec since the previous sample across all active targets,
// returning per-target stats as well as total relayed download/upload byte deltas in this interval.
func (f *Forwarder) SampleRates(elapsedSec float64) (map[packet.IPv4]TrafficStats, uint64, uint64) {
	if elapsedSec <= 0 {
		elapsedSec = 1
	}
	f.mu.RLock()
	defer f.mu.RUnlock()

	var totalDownDelta, totalUpDelta uint64
	out := make(map[packet.IPv4]TrafficStats, len(f.targets))
	for ip, t := range f.targets {
		curDown := t.downBytes.Load()
		curUp := t.upBytes.Load()
		dDelta := curDown - t.lastDownSample
		uDelta := curUp - t.lastUpSample
		t.lastDownSample = curDown
		t.lastUpSample = curUp

		totalDownDelta += dDelta
		totalUpDelta += uDelta

		out[ip] = TrafficStats{
			DownloadBps:    float64(dDelta) / elapsedSec,
			UploadBps:      float64(uDelta) / elapsedSec,
			TotalDownBytes: curDown,
			TotalUpBytes:   curUp,
			DroppedPackets: t.droppedPackets.Load(),
		}
	}
	return out, totalDownDelta, totalUpDelta
}
