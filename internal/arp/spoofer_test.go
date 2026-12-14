package arp

import (
	"sync"
	"testing"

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

func TestSpooferRejectsHostAndGateway(t *testing.T) {
	hostIP := packet.IPv4{192, 168, 1, 15}
	hostMAC := packet.MAC{0x02, 0x00, 0x00, 0x00, 0x00, 0x15}
	gwIP := packet.IPv4{192, 168, 1, 1}
	gwMAC := packet.MAC{0x80, 0x54, 0xd9, 0x00, 0x00, 0x01}

	ms := &mockSender{}
	sp := NewSpoofer(hostIP, hostMAC, gwIP, gwMAC, ms)

	if sp.SetTarget(hostIP, hostMAC) {
		t.Fatalf("spoofer must refuse host")
	}
	if sp.SetTarget(gwIP, gwMAC) {
		t.Fatalf("spoofer must refuse gateway")
	}
	if sp.ActiveCount() != 0 {
		t.Fatalf("expected 0 active targets, got %d", sp.ActiveCount())
	}
}

func TestSpooferSetTickAndRestoreAll(t *testing.T) {
	hostIP := packet.IPv4{192, 168, 1, 15}
	hostMAC := packet.MAC{0x02, 0x00, 0x00, 0x00, 0x00, 0x15}
	gwIP := packet.IPv4{192, 168, 1, 1}
	gwMAC := packet.MAC{0x80, 0x54, 0xd9, 0x00, 0x00, 0x01}
	targetIP := packet.IPv4{192, 168, 1, 42}
	targetMAC := packet.MAC{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}

	ms := &mockSender{}
	sp := NewSpoofer(hostIP, hostMAC, gwIP, gwMAC, ms)

	if !sp.SetTarget(targetIP, targetMAC) {
		t.Fatalf("expected SetTarget to succeed")
	}
	spoofFrames := ms.take()
	if len(spoofFrames) != 2 {
		t.Fatalf("expected 2 immediate spoof frames, got %d", len(spoofFrames))
	}
	op, sMAC, sIP, tMAC, tIP, ok := packet.ParseARP(spoofFrames[0])
	if !ok || op != packet.ARPOpReply || sMAC != hostMAC || sIP != gwIP || tMAC != targetMAC || tIP != targetIP {
		t.Fatalf("unexpected spoof frame to target: op=%d sMAC=%s sIP=%s tMAC=%s tIP=%s", op, sMAC, sIP, tMAC, tIP)
	}
	op, sMAC, sIP, tMAC, tIP, ok = packet.ParseARP(spoofFrames[1])
	if !ok || op != packet.ARPOpReply || sMAC != hostMAC || sIP != targetIP || tMAC != gwMAC || tIP != gwIP {
		t.Fatalf("unexpected spoof frame to gateway: op=%d sMAC=%s sIP=%s tMAC=%s tIP=%s", op, sMAC, sIP, tMAC, tIP)
	}

	restored := sp.RestoreAll()
	if restored != 1 || sp.ActiveCount() != 0 {
		t.Fatalf("expected 1 restored and 0 active, got %d / %d", restored, sp.ActiveCount())
	}

	restoreFrames := ms.take()
	expected := restoreBurstCount * 2
	if len(restoreFrames) != expected {
		t.Fatalf("expected %d restore frames, got %d", expected, len(restoreFrames))
	}
	// Check first restore pair carries true MACs.
	op, sMAC, sIP, tMAC, tIP, ok = packet.ParseARP(restoreFrames[0])
	if !ok || op != packet.ARPOpReply || sMAC != gwMAC || sIP != gwIP || tMAC != targetMAC || tIP != targetIP {
		t.Fatalf("unexpected restore frame to target: sMAC=%s sIP=%s", sMAC, sIP)
	}
	op, sMAC, sIP, tMAC, tIP, ok = packet.ParseARP(restoreFrames[1])
	if !ok || op != packet.ARPOpReply || sMAC != targetMAC || sIP != targetIP || tMAC != gwMAC || tIP != gwIP {
		t.Fatalf("unexpected restore frame to gateway: sMAC=%s sIP=%s", sMAC, sIP)
	}
}
