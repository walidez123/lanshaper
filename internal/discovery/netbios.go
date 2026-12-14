package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"time"

	"lanshaper/internal/packet"
)

// nbstatQuery is a standard NetBIOS Node Status (NBSTAT) wildcard query packet (50 bytes).
var nbstatQuery = []byte{
	0x13, 0x37, // Transaction ID
	0x00, 0x00, // Flags: query
	0x00, 0x01, // Questions: 1
	0x00, 0x00, // Answer RRs
	0x00, 0x00, // Authority RRs
	0x00, 0x00, // Additional RRs
	0x20, // Length 32 encoded wildcard "*"
	0x43, 0x4b, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
	0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
	0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
	0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
	0x00,       // Root label
	0x00, 0x21, // Type: NBSTAT (33)
	0x00, 0x01, // Class: IN (1)
}

// QueryNetBIOS queries UDP port 137 on ip for its Windows/Samba NetBIOS workstation name.
func QueryNetBIOS(ctx context.Context, ip packet.IPv4) string {
	if ip.IsZero() || ctx.Err() != nil {
		return ""
	}
	d := net.Dialer{Timeout: 300 * time.Millisecond}
	conn, err := d.DialContext(ctx, "udp4", net.JoinHostPort(ip.String(), "137"))
	if err != nil {
		return ""
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(350 * time.Millisecond))
	if _, err := conn.Write(nbstatQuery); err != nil {
		return ""
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}
	return ParseNetBIOSResponse(buf[:n])
}

// ParseNetBIOSResponse extracts the primary unique Workstation (<00>) name from an NBSTAT reply.
func ParseNetBIOSResponse(resp []byte) string {
	if len(resp) < 57 {
		return ""
	}
	// Skip 12-byte DNS-style header, then walk encoded name in Answer RR.
	pos := 12
	for pos < len(resp) {
		l := resp[pos]
		if l == 0 {
			pos++
			break
		}
		if l&0xc0 == 0xc0 {
			pos += 2
			break
		}
		pos += 1 + int(l)
	}
	// Need Type(2) + Class(2) + TTL(4) + RDLength(2) + NumNames(1) = 11 bytes.
	if pos+11 > len(resp) {
		return ""
	}
	rdLen := int(binary.BigEndian.Uint16(resp[pos+8 : pos+10]))
	pos += 10
	if pos+1 > len(resp) || pos+rdLen > len(resp) {
		return ""
	}
	numNames := int(resp[pos])
	pos++

	var fallback string
	for i := 0; i < numNames; i++ {
		if pos+18 > len(resp) {
			break
		}
		rawName := resp[pos : pos+15]
		suffix := resp[pos+15]
		flags := binary.BigEndian.Uint16(resp[pos+16 : pos+18])
		pos += 18

		isGroup := flags&0x8000 != 0
		if isGroup {
			continue
		}
		name := strings.TrimSpace(sanitizeASCII(rawName))
		if name == "" || strings.HasPrefix(name, "__") {
			continue
		}
		if suffix == 0x00 {
			return name
		}
		if fallback == "" {
			fallback = name
		}
	}
	return fallback
}
