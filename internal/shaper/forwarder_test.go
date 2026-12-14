package shaper

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"lanshaper/internal/packet"
)

type mockSender struct {
	mu     sync.Mutex
	frames [][]byte
}

func (m *mockSender) SendPacket(data []byte) error {
	cp := make([]byte, len(data))
	copy(cp, data)
	m.mu.Lock()
	m.frames = append(m.frames, cp)
	m.mu.Unlock()
	return nil
}

func (m *mockSender) take() [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.frames
	m.frames = nil
	return out
}

func makeIPv4Frame(ethDst, ethSrc packet.MAC, srcIP, dstIP packet.IPv4, size int) []byte {
	if size < packet.MinIPv4FrameLen {
		size = packet.MinIPv4FrameLen
	}
	b := make([]byte, size)
	copy(b[0:6], ethDst[:])
	copy(b[6:12], ethSrc[:])
	binary.BigEndian.PutUint16(b[12:14], packet.EtherTypeIPv4)
	b[14] = 0x45
	copy(b[26:30], srcIP[:])
	copy(b[30:34], dstIP[:])
	return b
}

func TestForwarderUploadDownloadAndBlock(t *testing.T) {
	hostIP := packet.IPv4{192, 168, 1, 15}
	hostMAC := packet.MAC{0x02, 0x00, 0x00, 0x00, 0x00, 0x15}
	gwIP := packet.IPv4{192, 168, 1, 1}
	gwMAC := packet.MAC{0x80, 0x54, 0xd9, 0x00, 0x00, 0x01}
	targetIP := packet.IPv4{192, 168, 1, 50}
	targetMAC := packet.MAC{0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33}
	remoteIP := packet.IPv4{1, 1, 1, 1}

	ms := &mockSender{}
	fwd := NewForwarder(hostIP, hostMAC, gwIP, gwMAC, ms)
	defer fwd.RemoveAll()

	// Set policy with download limit (unlimited upload) so both upload passthrough and download shaping are exercised.
	fwd.SetPolicy(DevicePolicy{
		IP:               targetIP,
		MAC:              targetMAC,
		DownloadLimitBps: 500 * 1024,
		UploadLimitBps:   0,
		Blocked:          false,
	})

	// 1. Upload packet (target -> hostMAC -> rewrite to gwMAC)
	upFrame := makeIPv4Frame(hostMAC, targetMAC, targetIP, remoteIP, 128)
	fwd.HandleFrame(upFrame)

	sent := ms.take()
	if len(sent) != 1 {
		t.Fatalf("expected 1 immediate upload frame, got %d", len(sent))
	}
	dst, src, _, _, ok := packet.ParseIPv4Meta(sent[0])
	if !ok || dst != gwMAC || src != hostMAC {
		t.Fatalf("upload MAC rewrite wrong: dst=%s src=%s", dst, src)
	}

	// 2. Download packet (gateway -> hostMAC -> queued and rewritten to targetMAC)
	downFrame := makeIPv4Frame(hostMAC, gwMAC, remoteIP, targetIP, 512)
	fwd.HandleFrame(downFrame)
	time.Sleep(30 * time.Millisecond)

	sent = ms.take()
	if len(sent) != 1 {
		t.Fatalf("expected 1 shaped download frame, got %d", len(sent))
	}
	dst, src, _, _, ok = packet.ParseIPv4Meta(sent[0])
	if !ok || dst != targetMAC || src != hostMAC {
		t.Fatalf("download MAC rewrite wrong: dst=%s src=%s", dst, src)
	}

	// 3. Host-to-remote and loopback frames must be ignored.
	fwd.HandleFrame(makeIPv4Frame(hostMAC, hostMAC, targetIP, remoteIP, 100))
	fwd.HandleFrame(makeIPv4Frame(hostMAC, gwMAC, remoteIP, hostIP, 100))
	time.Sleep(10 * time.Millisecond)
	if got := len(ms.take()); got != 0 {
		t.Fatalf("expected 0 forwarded frames for host/self traffic, got %d", got)
	}

	stats, downDelta, upDelta := fwd.SampleRates(1.0)
	st, exists := stats[targetIP]
	if !exists || st.TotalDownBytes != 512 || st.TotalUpBytes != 128 || downDelta != 512 || upDelta != 128 {
		t.Fatalf("expected exact forwarded counts (down=512, up=128), got %+v delta=(%d,%d)", st, downDelta, upDelta)
	}

	// 4. Blocked policy drops both upload and download frames and reports 0 B/s delta.
	fwd.SetPolicy(DevicePolicy{
		IP:      targetIP,
		MAC:     targetMAC,
		Blocked: true,
	})
	fwd.HandleFrame(upFrame)
	fwd.HandleFrame(downFrame)
	time.Sleep(20 * time.Millisecond)
	if got := len(ms.take()); got != 0 {
		t.Fatalf("expected 0 forwarded frames while blocked, got %d", got)
	}
	_, downDelta2, upDelta2 := fwd.SampleRates(1.0)
	if downDelta2 != 0 || upDelta2 != 0 {
		t.Fatalf("blocked frames must not count as delivered usage, got deltas (%d,%d)", downDelta2, upDelta2)
	}
}

func TestForwarderMonitorOnlyPassthrough(t *testing.T) {
	hostIP := packet.IPv4{192, 168, 1, 15}
	hostMAC := packet.MAC{0x02, 0x00, 0x00, 0x00, 0x00, 0x15}
	gwIP := packet.IPv4{192, 168, 1, 1}
	gwMAC := packet.MAC{0x80, 0x54, 0xd9, 0x00, 0x00, 0x01}
	targetIP := packet.IPv4{192, 168, 1, 60}
	targetMAC := packet.MAC{0xaa, 0xbb, 0xcc, 0x44, 0x55, 0x66}
	remoteIP := packet.IPv4{8, 8, 8, 8}

	ms := &mockSender{}
	fwd := NewForwarder(hostIP, hostMAC, gwIP, gwMAC, ms)
	defer fwd.RemoveAll()

	fwd.SetPolicy(DevicePolicy{
		IP:          targetIP,
		MAC:         targetMAC,
		MonitorOnly: true,
	})

	fwd.HandleFrame(makeIPv4Frame(hostMAC, targetMAC, targetIP, remoteIP, 200))
	fwd.HandleFrame(makeIPv4Frame(hostMAC, gwMAC, remoteIP, targetIP, 900))

	sent := ms.take()
	if len(sent) != 2 {
		t.Fatalf("expected 2 passthrough frames in MonitorOnly mode, got %d", len(sent))
	}
	stats, dDelta, uDelta := fwd.SampleRates(1.0)
	if dDelta != 900 || uDelta != 200 || stats[targetIP].DownloadBps != 900 || stats[targetIP].UploadBps != 200 {
		t.Fatalf("unexpected MonitorOnly stats: %+v deltas=(%d,%d)", stats[targetIP], dDelta, uDelta)
	}
}
