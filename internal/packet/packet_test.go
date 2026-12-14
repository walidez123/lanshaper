package packet

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestBuildAndParseARPRequest(t *testing.T) {
	srcMAC := MAC{0x02, 0x00, 0x00, 0x00, 0x00, 0x15}
	srcIP := IPv4{192, 168, 1, 15}
	dstIP := IPv4{192, 168, 1, 1}

	frame := BuildARPRequest(srcMAC, srcIP, dstIP)
	if len(frame) != ARPFrameLen {
		t.Fatalf("expected length %d, got %d", ARPFrameLen, len(frame))
	}
	if !bytes.Equal(frame[0:6], BroadcastMAC[:]) {
		t.Fatalf("expected broadcast dst MAC, got %x", frame[0:6])
	}
	if !bytes.Equal(frame[6:12], srcMAC[:]) {
		t.Fatalf("expected src MAC %x, got %x", srcMAC[:], frame[6:12])
	}
	if et := binary.BigEndian.Uint16(frame[12:14]); et != EtherTypeARP {
		t.Fatalf("expected EtherType 0x0806, got 0x%04x", et)
	}

	op, sMAC, sIP, tMAC, tIP, ok := ParseARP(frame)
	if !ok {
		t.Fatalf("ParseARP returned ok=false")
	}
	if op != ARPOpRequest {
		t.Fatalf("expected op %d, got %d", ARPOpRequest, op)
	}
	if sMAC != srcMAC || sIP != srcIP || !tMAC.IsZero() || tIP != dstIP {
		t.Fatalf("unexpected parsed fields: sMAC=%s sIP=%s tMAC=%s tIP=%s", sMAC, sIP, tMAC, tIP)
	}
}

func TestBuildAndParseARPReply(t *testing.T) {
	ethDst := MAC{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	ethSrc := MAC{0x02, 0x00, 0x00, 0x00, 0x00, 0x15}
	senderMAC := MAC{0x02, 0x00, 0x00, 0x00, 0x00, 0x15}
	senderIP := IPv4{192, 168, 1, 1}
	targetMAC := ethDst
	targetIP := IPv4{192, 168, 1, 42}

	frame := BuildARPReply(ethDst, ethSrc, senderMAC, senderIP, targetMAC, targetIP)
	op, sMAC, sIP, tMAC, tIP, ok := ParseARP(frame)
	if !ok {
		t.Fatalf("ParseARP returned ok=false")
	}
	if op != ARPOpReply {
		t.Fatalf("expected op %d, got %d", ARPOpReply, op)
	}
	if sMAC != senderMAC || sIP != senderIP || tMAC != targetMAC || tIP != targetIP {
		t.Fatalf("mismatch: got (%s,%s,%s,%s)", sMAC, sIP, tMAC, tIP)
	}
}

func TestParseIPv4MetaAndRewriteMACs(t *testing.T) {
	frame := make([]byte, MinIPv4FrameLen)
	origDst := MAC{0x80, 0x54, 0xd9, 0x00, 0x00, 0x01}
	origSrc := MAC{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	copy(frame[0:6], origDst[:])
	copy(frame[6:12], origSrc[:])
	binary.BigEndian.PutUint16(frame[12:14], EtherTypeIPv4)
	frame[14] = 0x45 // IPv4, IHL=5
	copy(frame[26:30], []byte{192, 168, 1, 50})
	copy(frame[30:34], []byte{8, 8, 8, 8})

	dst, src, sip, dip, ok := ParseIPv4Meta(frame)
	if !ok {
		t.Fatalf("ParseIPv4Meta returned ok=false")
	}
	if dst != origDst || src != origSrc {
		t.Fatalf("MAC mismatch: dst=%s src=%s", dst, src)
	}
	if sip != (IPv4{192, 168, 1, 50}) || dip != (IPv4{8, 8, 8, 8}) {
		t.Fatalf("IP mismatch: sip=%s dip=%s", sip, dip)
	}

	newDst := MAC{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}
	newSrc := MAC{0xde, 0xad, 0xbe, 0xef, 0x00, 0x02}
	RewriteEthMACs(frame, newDst, newSrc)

	dst2, src2, _, _, ok := ParseIPv4Meta(frame)
	if !ok || dst2 != newDst || src2 != newSrc {
		t.Fatalf("RewriteEthMACs failed: dst=%s src=%s ok=%v", dst2, src2, ok)
	}
}

func TestParseRejectsInvalidFrames(t *testing.T) {
	if _, _, _, _, _, ok := ParseARP(make([]byte, 10)); ok {
		t.Fatalf("expected ParseARP to reject short frame")
	}
	if _, _, _, _, ok := ParseIPv4Meta(make([]byte, 10)); ok {
		t.Fatalf("expected ParseIPv4Meta to reject short frame")
	}
	v6 := make([]byte, MinIPv4FrameLen)
	binary.BigEndian.PutUint16(v6[12:14], 0x86DD)
	if _, _, _, _, ok := ParseIPv4Meta(v6); ok {
		t.Fatalf("expected ParseIPv4Meta to reject IPv6 frame")
	}
}

func TestAddressParsing(t *testing.T) {
	ip, err := ParseIPv4("192.168.1.15")
	if err != nil || ip != (IPv4{192, 168, 1, 15}) {
		t.Fatalf("ParseIPv4 failed: %v %v", ip, err)
	}
	if IPv4FromUint32LE(ip.Uint32LE()) != ip {
		t.Fatalf("Uint32LE round-trip failed")
	}
	mac, err := ParseMAC("80-54-D9-00-00-01")
	if err != nil || mac.String() != "80:54:d9:00:00:01" {
		t.Fatalf("ParseMAC failed: %s %v", mac, err)
	}
}
