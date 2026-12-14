package discovery

import (
	"encoding/binary"
	"testing"

	"lanshaper/internal/packet"
)

func TestParseDHCP(t *testing.T) {
	// Construct Ethernet(14) + IPv4(20) + UDP(8) + BOOTP(240) + Options
	opts := []byte{
		53, 1, 3, // DHCP Request
		12, 13, 'G', 'a', 'l', 'a', 'x', 'y', '-', 'A', '5', '5', '-', '5', 'G',
		50, 4, 192, 168, 1, 44,
		60, 15, 'a', 'n', 'd', 'r', 'o', 'i', 'd', '-', 'd', 'h', 'c', 'p', '-', '1', '4',
		255,
	}
	frame := make([]byte, 14+20+8+240+len(opts))
	binary.BigEndian.PutUint16(frame[12:14], packet.EtherTypeIPv4)
	frame[14] = 0x45
	frame[23] = 17 // UDP
	// UDP ports 68 -> 67
	binary.BigEndian.PutUint16(frame[34:36], 68)
	binary.BigEndian.PutUint16(frame[36:38], 67)
	// DHCP header starts at 42
	dhcp := frame[42:]
	dhcp[0] = 1 // Request
	dhcp[1] = 1 // Ethernet
	dhcp[2] = 6 // MAC len
	mac := packet.MAC{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	copy(dhcp[28:34], mac[:])
	copy(dhcp[236:240], []byte{99, 130, 83, 99})
	copy(dhcp[240:], opts)

	info, ok := ParseDHCP(frame)
	if !ok {
		t.Fatalf("ParseDHCP returned ok=false")
	}
	if info.MAC != mac {
		t.Fatalf("MAC mismatch: got %s, want %s", info.MAC, mac)
	}
	if info.IP != (packet.IPv4{192, 168, 1, 44}) {
		t.Fatalf("IP mismatch: got %s", info.IP)
	}
	if info.Hostname != "Galaxy-A55-5G" {
		t.Fatalf("Hostname mismatch: got %q", info.Hostname)
	}
	if info.VendorClass != "android-dhcp-14" {
		t.Fatalf("VendorClass mismatch: got %q", info.VendorClass)
	}
}

func TestParseNetBIOSResponse(t *testing.T) {
	// Build minimal NBSTAT response with 1 unique <00> name "DESKTOP-TEST"
	var resp []byte
	resp = append(resp, make([]byte, 12)...) // header
	// Encoded name: len 32 + 32 bytes + 0x00
	resp = append(resp, 32)
	resp = append(resp, make([]byte, 32)...)
	resp = append(resp, 0x00)
	// Type(2), Class(2), TTL(4), RDLength(2 = 1 + 18 = 19)
	resp = append(resp, 0x00, 0x21, 0x00, 0x01, 0, 0, 0, 10, 0x00, 19)
	resp = append(resp, 1) // numNames=1
	entry := make([]byte, 18)
	copy(entry[:15], "DESKTOP-TEST   ")
	entry[15] = 0x00 // Workstation unique
	resp = append(resp, entry...)

	got := ParseNetBIOSResponse(resp)
	if got != "DESKTOP-TEST" {
		t.Fatalf("expected DESKTOP-TEST, got %q", got)
	}
}

func TestParseMDNSPacket(t *testing.T) {
	// Build minimal mDNS response with 1 A record + 1 TXT record (md=Chromecast, fn=Living Room TV)
	var msg []byte
	msg = append(msg, 0, 0, 0x84, 0x00) // flags: response + AA
	msg = append(msg, 0, 0)             // QD=0
	msg = append(msg, 0, 2)             // AN=2
	msg = append(msg, 0, 0, 0, 0)       // NS=0, AR=0

	// RR1: livingroom.local. A 192.168.1.90
	msg = append(msg, 10)
	msg = append(msg, "livingroom"...)
	msg = append(msg, 5)
	msg = append(msg, "local"...)
	msg = append(msg, 0)
	msg = append(msg, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 90)

	// RR2: _googlecast._tcp.local. TXT "md=Chromecast" "fn=Living Room TV"
	msg = append(msg, 11)
	msg = append(msg, "_googlecast"...)
	msg = append(msg, 4)
	msg = append(msg, "_tcp"...)
	msg = append(msg, 5)
	msg = append(msg, "local"...)
	msg = append(msg, 0)
	txt1 := "md=Chromecast"
	txt2 := "fn=Living Room TV"
	rdLen := 1 + len(txt1) + 1 + len(txt2)
	msg = append(msg, 0, 16, 0, 1, 0, 0, 0, 120, byte(rdLen>>8), byte(rdLen))
	msg = append(msg, byte(len(txt1)))
	msg = append(msg, txt1...)
	msg = append(msg, byte(len(txt2)))
	msg = append(msg, txt2...)

	info, ok := ParseMDNSPacket(msg, packet.IPv4{192, 168, 1, 90})
	if !ok {
		t.Fatalf("ParseMDNSPacket returned ok=false")
	}
	if info.Hostname != "livingroom" || info.Model != "Chromecast" || info.FriendlyName != "Living Room TV" || info.ServiceHint != "Chromecast" {
		t.Fatalf("unexpected MDNSInfo: %+v", info)
	}
}

func TestParseUPnPXML(t *testing.T) {
	xmlData := []byte(`<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
    <friendlyName>[TV] Samsung 6 Series (55)</friendlyName>
    <manufacturer>Samsung Electronics</manufacturer>
    <modelName>UE55TU7000</modelName>
  </device>
</root>`)
	mfg, model, friendly, devType := ParseUPnPXML(xmlData)
	if mfg != "Samsung Electronics" || model != "UE55TU7000" || friendly != "[TV] Samsung 6 Series (55)" || devType == "" {
		t.Fatalf("unexpected UPnP XML fields: %q %q %q %q", mfg, model, friendly, devType)
	}
}

func TestClassifyDevice(t *testing.T) {
	cases := []struct {
		name      string
		rec       HostRecord
		wantType  string
		wantModel string
	}{
		{
			name: "Samsung A55 via DHCP",
			rec: HostRecord{
				Vendor:          "Randomized MAC",
				DHCPHostname:    "Galaxy-A55-5G",
				DHCPVendorClass: "android-dhcp-14",
			},
			wantType:  "Phone",
			wantModel: "Samsung Galaxy A55 5G",
		},
		{
			name: "Vivo Phone via DHCP",
			rec: HostRecord{
				Vendor:          "Vivo",
				DHCPHostname:    "vivo-V2322",
				DHCPVendorClass: "android-dhcp-14",
			},
			wantType:  "Phone",
			wantModel: "Vivo V2322",
		},
		{
			name: "Randomized MAC with android-dhcp-14 only",
			rec: HostRecord{
				Vendor:          "Randomized MAC",
				DHCPVendorClass: "android-dhcp-14",
			},
			wantType:  "Phone",
			wantModel: "Android Phone",
		},
		{
			name: "Windows PC via DHCP Option 60",
			rec: HostRecord{
				Vendor:          "Intel",
				DHCPVendorClass: "MSFT 5.0",
			},
			wantType:  "PC",
			wantModel: "Windows PC",
		},
		{
			name: "Samsung Smart TV via UPnP",
			rec: HostRecord{
				Vendor:        "Samsung",
				Model:         "UE55TU7000",
				FriendlyName:  "[TV] Samsung 6 Series (55)",
				DeviceTypeURI: "urn:schemas-upnp-org:device:MediaRenderer:1",
			},
			wantType:  "TV",
			wantModel: "Samsung UE55TU7000",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotType, gotModel := ClassifyDevice(tc.rec)
			if gotType != tc.wantType || gotModel != tc.wantModel {
				t.Fatalf("got (%q, %q), want (%q, %q)", gotType, gotModel, tc.wantType, tc.wantModel)
			}
		})
	}
}
