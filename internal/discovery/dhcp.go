package discovery

import (
	"encoding/binary"
	"strings"

	"lanshaper/internal/packet"
)

// DHCPInfo holds client identity extracted from a DHCPv4 request/discover frame.
type DHCPInfo struct {
	MAC         packet.MAC
	IP          packet.IPv4
	Hostname    string
	VendorClass string
}

// ParseDHCP extracts client MAC, IP, Option 12 (Hostname), and Option 60 (Vendor Class)
// from a captured Ethernet+IPv4+UDP DHCP client packet (ports 68 -> 67).
func ParseDHCP(frame []byte) (DHCPInfo, bool) {
	if len(frame) < packet.EthHeaderLen+20+8+240 {
		return DHCPInfo{}, false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != packet.EtherTypeIPv4 {
		return DHCPInfo{}, false
	}
	ipStart := packet.EthHeaderLen
	if frame[ipStart]>>4 != 4 {
		return DHCPInfo{}, false
	}
	ihl := int(frame[ipStart]&0x0f) * 4
	if ihl < 20 || len(frame) < ipStart+ihl+8+240 {
		return DHCPInfo{}, false
	}
	// Protocol 17 = UDP
	if frame[ipStart+9] != 17 {
		return DHCPInfo{}, false
	}

	udpStart := ipStart + ihl
	srcPort := binary.BigEndian.Uint16(frame[udpStart : udpStart+2])
	dstPort := binary.BigEndian.Uint16(frame[udpStart+2 : udpStart+4])
	if srcPort != 68 || dstPort != 67 {
		return DHCPInfo{}, false
	}

	dhcp := frame[udpStart+8:]
	if len(dhcp) < 240 {
		return DHCPInfo{}, false
	}
	// BOOTP Request (op=1), Ethernet (htype=1, hlen=6)
	if dhcp[0] != 1 || dhcp[1] != 1 || dhcp[2] != 6 {
		return DHCPInfo{}, false
	}
	// Magic cookie 99.130.83.99
	if dhcp[236] != 99 || dhcp[237] != 130 || dhcp[238] != 83 || dhcp[239] != 99 {
		return DHCPInfo{}, false
	}

	var info DHCPInfo
	copy(info.MAC[:], dhcp[28:34])
	if info.MAC.IsZero() {
		return DHCPInfo{}, false
	}
	// Use ciaddr (bytes 12..16) if non-zero; Option 50 may override below.
	copy(info.IP[:], dhcp[12:16])

	opts := dhcp[240:]
	for i := 0; i < len(opts); {
		code := opts[i]
		if code == 255 {
			break // End
		}
		if code == 0 {
			i++ // Pad
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		i += 2
		if i+optLen > len(opts) {
			break
		}
		val := opts[i : i+optLen]
		i += optLen

		switch code {
		case 12: // Hostname
			info.Hostname = sanitizeASCII(val)
		case 50: // Requested IPv4
			if len(val) == 4 && info.IP.IsZero() {
				copy(info.IP[:], val)
			}
		case 60: // Vendor Class Identifier
			info.VendorClass = sanitizeASCII(val)
		}
	}

	if info.Hostname == "" && info.VendorClass == "" {
		return DHCPInfo{}, false
	}
	return info, true
}

func sanitizeASCII(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c <= 0x7e {
			sb.WriteByte(c)
		}
	}
	return strings.TrimSpace(sb.String())
}
