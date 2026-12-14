package discovery

import (
	"context"
	"path/filepath"
	"testing"

	"lanshaper/internal/packet"
)

func TestSubnetHostsCapsAtSlash24(t *testing.T) {
	hosts := SubnetHosts(packet.IPv4{192, 168, 1, 15}, packet.IPv4{255, 255, 0, 0})
	if len(hosts) != 254 {
		t.Fatalf("expected 254 hosts when capped to /24, got %d", len(hosts))
	}
	if hosts[0] != (packet.IPv4{192, 168, 1, 1}) || hosts[len(hosts)-1] != (packet.IPv4{192, 168, 1, 254}) {
		t.Fatalf("unexpected range: first=%s last=%s", hosts[0], hosts[len(hosts)-1])
	}

	slash29 := SubnetHosts(packet.IPv4{10, 0, 0, 2}, packet.IPv4{255, 255, 255, 248})
	if len(slash29) != 6 {
		t.Fatalf("expected 6 hosts for /29, got %d", len(slash29))
	}
}

func TestScannerObserveAndScan(t *testing.T) {
	hostIP := packet.IPv4{192, 168, 1, 15}
	hostMAC := packet.MAC{0x02, 0x00, 0x00, 0x00, 0x00, 0x15}
	gwIP := packet.IPv4{192, 168, 1, 1}
	gwMAC := packet.MAC{0x80, 0x54, 0xd9, 0x00, 0x00, 0x01}
	phoneIP := packet.IPv4{192, 168, 1, 77}
	phoneMAC := packet.MAC{0x04, 0x0c, 0xce, 0x11, 0x22, 0x33}

	resolver := func(dst, _ packet.IPv4) (packet.MAC, error) {
		if dst == phoneIP {
			return phoneMAC, nil
		}
		return packet.MAC{}, context.DeadlineExceeded
	}

	sc := NewScanner(hostIP, packet.IPv4{255, 255, 255, 0}, hostMAC, gwIP, gwMAC, resolver, nil)
	if err := sc.Scan(context.Background()); err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	snap := sc.Snapshot()
	if len(snap) != 3 {
		t.Fatalf("expected 3 devices (gateway, host, phone), got %d", len(snap))
	}
	if !snap[0].IsGateway || snap[0].Vendor != "Huawei" {
		t.Fatalf("expected Huawei gateway first, got %+v", snap[0])
	}
	if !snap[1].IsHost {
		t.Fatalf("expected host second, got %+v", snap[1])
	}
	if snap[2].IP != phoneIP || snap[2].Vendor != "Apple" {
		t.Fatalf("expected Apple phone third, got %+v", snap[2])
	}

	// Passive ARP observation for another device
	tvIP := packet.IPv4{192, 168, 1, 90}
	tvMAC := packet.MAC{0x00, 0x12, 0x47, 0xaa, 0xbb, 0xcc}
	sc.ObserveARP(packet.BuildARPRequest(tvMAC, tvIP, gwIP))

	snap2 := sc.Snapshot()
	if len(snap2) != 4 {
		t.Fatalf("expected 4 devices after passive ARP, got %d", len(snap2))
	}
}

func TestStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lanshaper-config.json")
	st, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	if err := st.Upsert("80-54-D9-00-00-01", SavedDevice{Nickname: "Main Router"}); err != nil {
		t.Fatalf("Upsert failed: %v", err)
	}

	st2, err := NewStore(path)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	got, ok := st2.Get("80:54:d9:00:00:01")
	if !ok || got.Nickname != "Main Router" {
		t.Fatalf("unexpected loaded device: %+v ok=%v", got, ok)
	}
}
