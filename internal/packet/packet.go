package packet

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

const (
	EthHeaderLen   = 14
	ARPHeaderLen   = 28
	ARPFrameLen    = EthHeaderLen + ARPHeaderLen // 42
	MinIPv4FrameLen = EthHeaderLen + 20           // 34

	EtherTypeIPv4 uint16 = 0x0800
	EtherTypeARP  uint16 = 0x0806

	ARPHTypeEth  uint16 = 1
	ARPOpRequest uint16 = 1
	ARPOpReply   uint16 = 2
)

// BroadcastMAC is the Ethernet broadcast address ff:ff:ff:ff:ff:ff.
var BroadcastMAC = MAC{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// IPv4 represents a 4-byte IPv4 address.
type IPv4 [4]byte

// MAC represents a 6-byte Ethernet MAC address.
type MAC [6]byte

func (ip IPv4) String() string {
	return fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
}

func (ip IPv4) IsZero() bool {
	return ip == IPv4{}
}

// Uint32LE returns the IPv4 address encoded in host little-endian uint32 order
// expected by Windows IP Helper APIs (such as GetIpForwardTable and SendARP).
func (ip IPv4) Uint32LE() uint32 {
	return binary.LittleEndian.Uint32(ip[:])
}

// IPv4FromUint32LE converts a Windows IP Helper little-endian IPv4 uint32 to IPv4.
func IPv4FromUint32LE(v uint32) IPv4 {
	var ip IPv4
	binary.LittleEndian.PutUint32(ip[:], v)
	return ip
}

// ParseIPv4 parses a dotted-decimal IPv4 string.
func ParseIPv4(s string) (IPv4, error) {
	parsed := net.ParseIP(strings.TrimSpace(s))
	if parsed == nil {
		return IPv4{}, fmt.Errorf("invalid IPv4 address %q", s)
	}
	v4 := parsed.To4()
	if v4 == nil {
		return IPv4{}, fmt.Errorf("not an IPv4 address %q", s)
	}
	var out IPv4
	copy(out[:], v4)
	return out, nil
}

func (m MAC) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

func (m MAC) IsZero() bool {
	return m == MAC{}
}

// ParseMAC parses a colon- or hyphen-separated 6-byte MAC address.
func ParseMAC(s string) (MAC, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(hw) != 6 {
		return MAC{}, fmt.Errorf("invalid MAC address %q", s)
	}
	var out MAC
	copy(out[:], hw)
	return out, nil
}

// BuildARPRequest constructs a 42-byte Ethernet + ARP request broadcast frame.
func BuildARPRequest(srcMAC MAC, srcIP, dstIP IPv4) []byte {
	frame := make([]byte, ARPFrameLen)
	copy(frame[0:6], BroadcastMAC[:])
	copy(frame[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], EtherTypeARP)

	arp := frame[EthHeaderLen:]
	binary.BigEndian.PutUint16(arp[0:2], ARPHTypeEth)
	binary.BigEndian.PutUint16(arp[2:4], EtherTypeIPv4)
	arp[4] = 6
	arp[5] = 4
	binary.BigEndian.PutUint16(arp[6:8], ARPOpRequest)
	copy(arp[8:14], srcMAC[:])
	copy(arp[14:18], srcIP[:])
	// Target hardware address stays 00:00:00:00:00:00 in ARP requests.
	copy(arp[24:28], dstIP[:])
	return frame
}

// BuildARPReply constructs a 42-byte Ethernet + ARP reply frame.
func BuildARPReply(ethDstMAC, ethSrcMAC, senderMAC MAC, senderIP IPv4, targetMAC MAC, targetIP IPv4) []byte {
	frame := make([]byte, ARPFrameLen)
	copy(frame[0:6], ethDstMAC[:])
	copy(frame[6:12], ethSrcMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], EtherTypeARP)

	arp := frame[EthHeaderLen:]
	binary.BigEndian.PutUint16(arp[0:2], ARPHTypeEth)
	binary.BigEndian.PutUint16(arp[2:4], EtherTypeIPv4)
	arp[4] = 6
	arp[5] = 4
	binary.BigEndian.PutUint16(arp[6:8], ARPOpReply)
	copy(arp[8:14], senderMAC[:])
	copy(arp[14:18], senderIP[:])
	copy(arp[18:24], targetMAC[:])
	copy(arp[24:28], targetIP[:])
	return frame
}

// ParseARP validates and extracts fields from an Ethernet + ARP frame.
func ParseARP(frame []byte) (op uint16, senderMAC MAC, senderIP IPv4, targetMAC MAC, targetIP IPv4, ok bool) {
	if len(frame) < ARPFrameLen {
		return 0, MAC{}, IPv4{}, MAC{}, IPv4{}, false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != EtherTypeARP {
		return 0, MAC{}, IPv4{}, MAC{}, IPv4{}, false
	}
	arp := frame[EthHeaderLen:]
	if binary.BigEndian.Uint16(arp[0:2]) != ARPHTypeEth ||
		binary.BigEndian.Uint16(arp[2:4]) != EtherTypeIPv4 ||
		arp[4] != 6 ||
		arp[5] != 4 {
		return 0, MAC{}, IPv4{}, MAC{}, IPv4{}, false
	}
	op = binary.BigEndian.Uint16(arp[6:8])
	copy(senderMAC[:], arp[8:14])
	copy(senderIP[:], arp[14:18])
	copy(targetMAC[:], arp[18:24])
	copy(targetIP[:], arp[24:28])
	return op, senderMAC, senderIP, targetMAC, targetIP, true
}

// ParseIPv4Meta extracts Ethernet MACs and IPv4 source/destination addresses without allocations.
func ParseIPv4Meta(frame []byte) (ethDst, ethSrc MAC, srcIP, dstIP IPv4, ok bool) {
	if len(frame) < MinIPv4FrameLen {
		return MAC{}, MAC{}, IPv4{}, IPv4{}, false
	}
	if binary.BigEndian.Uint16(frame[12:14]) != EtherTypeIPv4 {
		return MAC{}, MAC{}, IPv4{}, IPv4{}, false
	}
	if frame[EthHeaderLen]>>4 != 4 {
		return MAC{}, MAC{}, IPv4{}, IPv4{}, false
	}
	copy(ethDst[:], frame[0:6])
	copy(ethSrc[:], frame[6:12])
	copy(srcIP[:], frame[EthHeaderLen+12:EthHeaderLen+16])
	copy(dstIP[:], frame[EthHeaderLen+16:EthHeaderLen+20])
	return ethDst, ethSrc, srcIP, dstIP, true
}

// RewriteEthMACs updates Ethernet destination and source MAC addresses in place.
func RewriteEthMACs(frame []byte, newDst, newSrc MAC) {
	if len(frame) < EthHeaderLen {
		return
	}
	copy(frame[0:6], newDst[:])
	copy(frame[6:12], newSrc[:])
}
