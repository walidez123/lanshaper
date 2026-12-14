package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"time"

	"lanshaper/internal/packet"
)

// MDNSInfo holds hostname, model, friendly name, and service hints parsed from mDNS packets.
type MDNSInfo struct {
	IP           packet.IPv4
	Hostname     string
	Model        string
	FriendlyName string
	ServiceHint  string
}

var mdnsServiceQueries = []string{
	"_services._dns-sd._udp.local",
	"_googlecast._tcp.local",
	"_airplay._tcp.local",
	"_companion-link._tcp.local",
	"_device-info._tcp.local",
	"_ipp._tcp.local",
}

// ProbeMDNS sends multicast mDNS service discovery queries and forwards parsed responses.
func ProbeMDNS(ctx context.Context, onResult func(MDNSInfo)) {
	if onResult == nil {
		return
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return
	}
	defer conn.Close()

	dst := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	for _, svc := range mdnsServiceQueries {
		if ctx.Err() != nil {
			return
		}
		q := buildMDNSQuery(svc)
		_, _ = conn.WriteToUDP(q, dst)
	}

	deadline := time.Now().Add(1500 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetReadDeadline(deadline)

	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return
		}
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		v4 := src.IP.To4()
		if v4 == nil {
			continue
		}
		var ip packet.IPv4
		copy(ip[:], v4)
		if info, ok := ParseMDNSPacket(buf[:n], ip); ok {
			onResult(info)
		}
	}
}

// StartMDNSListener passively listens on multicast 224.0.0.251:5353 until ctx is cancelled.
// Failure to bind (e.g. if exclusive socket conflict occurs) is silently ignored.
func StartMDNSListener(ctx context.Context, onResult func(MDNSInfo)) {
	if onResult == nil {
		return
	}
	mcast := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	conn, err := net.ListenMulticastUDP("udp4", nil, mcast)
	if err != nil {
		return
	}
	defer conn.Close()

	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if src == nil {
			continue
		}
		v4 := src.IP.To4()
		if v4 == nil {
			continue
		}
		var ip packet.IPv4
		copy(ip[:], v4)
		if info, ok := ParseMDNSPacket(buf[:n], ip); ok {
			onResult(info)
		}
	}
}

func buildMDNSQuery(name string) []byte {
	pkt := make([]byte, 12, 128)
	// Header stays zeroed except QDCOUNT=1.
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00)       // root
	pkt = append(pkt, 0x00, 0x0c) // Type PTR (12)
	pkt = append(pkt, 0x00, 0x01) // Class IN (1)
	return pkt
}

// ParseMDNSPacket parses an mDNS response message safely with DNS pointer-compression loop protection.
func ParseMDNSPacket(msg []byte, senderIP packet.IPv4) (MDNSInfo, bool) {
	if len(msg) < 12 {
		return MDNSInfo{}, false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return MDNSInfo{}, false // Not a response
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	nsCount := int(binary.BigEndian.Uint16(msg[8:10]))
	arCount := int(binary.BigEndian.Uint16(msg[10:12]))

	pos := 12
	for i := 0; i < qdCount; i++ {
		_, next, ok := decodeDNSName(msg, pos)
		if !ok || next+4 > len(msg) {
			return MDNSInfo{}, false
		}
		pos = next + 4
	}

	info := MDNSInfo{IP: senderIP}
	totalRRs := anCount + nsCount + arCount
	for i := 0; i < totalRRs && pos < len(msg); i++ {
		rrName, next, ok := decodeDNSName(msg, pos)
		if !ok || next+10 > len(msg) {
			break
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdLen > len(msg) {
			break
		}
		rdata := msg[rdataStart : rdataStart+rdLen]
		pos = rdataStart + rdLen

		lowerName := strings.ToLower(rrName)
		switch rrType {
		case 1: // A record
			if rdLen == 4 && senderIP == (packet.IPv4{rdata[0], rdata[1], rdata[2], rdata[3]}) {
				if host := cleanMDNSHostname(rrName); host != "" && info.Hostname == "" {
					info.Hostname = host
				}
			}
		case 12: // PTR
			if target, _, ok := decodeDNSName(msg, rdataStart); ok {
				if hint := extractServiceHint(lowerName + " " + strings.ToLower(target)); hint != "" && info.ServiceHint == "" {
					info.ServiceHint = hint
				}
			}
		case 33: // SRV
			if rdLen > 6 {
				if target, _, ok := decodeDNSName(msg, rdataStart+6); ok {
					if host := cleanMDNSHostname(target); host != "" && info.Hostname == "" {
						info.Hostname = host
					}
				}
			}
			if hint := extractServiceHint(lowerName); hint != "" && info.ServiceHint == "" {
				info.ServiceHint = hint
			}
		case 16: // TXT
			if hint := extractServiceHint(lowerName); hint != "" && info.ServiceHint == "" {
				info.ServiceHint = hint
			}
			parseTXTRecord(rdata, &info)
		}
	}

	if info.Hostname == "" && info.Model == "" && info.FriendlyName == "" && info.ServiceHint == "" {
		return MDNSInfo{}, false
	}
	return info, true
}

func parseTXTRecord(rdata []byte, info *MDNSInfo) {
	for i := 0; i < len(rdata); {
		l := int(rdata[i])
		i++
		if i+l > len(rdata) {
			break
		}
		entry := string(rdata[i : i+l])
		i += l
		k, v, hasEq := strings.Cut(entry, "=")
		if !hasEq {
			continue
		}
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "md", "model", "am":
			if info.Model == "" {
				info.Model = v
			}
		case "fn":
			if info.FriendlyName == "" {
				info.FriendlyName = v
			}
		case "ty":
			if info.Model == "" {
				info.Model = v
			}
		}
	}
}

func cleanMDNSHostname(name string) string {
	n := strings.TrimSuffix(strings.TrimSpace(name), ".")
	n = strings.TrimSuffix(n, ".local")
	if strings.Contains(n, "._tcp") || strings.Contains(n, "._udp") {
		return ""
	}
	return n
}

func extractServiceHint(s string) string {
	switch {
	case strings.Contains(s, "_googlecast"):
		return "Chromecast"
	case strings.Contains(s, "_airplay"):
		return "AirPlay"
	case strings.Contains(s, "_apple-mobdev2"), strings.Contains(s, "_companion-link"):
		return "Apple Device"
	case strings.Contains(s, "_ipp"), strings.Contains(s, "_printer"):
		return "Printer"
	default:
		return ""
	}
}

func decodeDNSName(msg []byte, offset int) (string, int, bool) {
	var parts []string
	cur := offset
	nextPos := 0
	jumped := false
	const maxHops = 16

	for hops := 0; hops < maxHops; hops++ {
		if cur >= len(msg) {
			return "", 0, false
		}
		l := int(msg[cur])
		if l == 0 {
			if !jumped {
				nextPos = cur + 1
			}
			return strings.Join(parts, "."), nextPos, true
		}
		if l&0xc0 == 0xc0 {
			if cur+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3fff)
			if !jumped {
				nextPos = cur + 2
				jumped = true
			}
			cur = ptr
			continue
		}
		if l&0xc0 != 0 {
			return "", 0, false
		}
		cur++
		if cur+l > len(msg) {
			return "", 0, false
		}
		parts = append(parts, string(msg[cur:cur+l]))
		cur += l
	}
	return "", 0, false
}
