//go:build windows

package pcap

import (
	"fmt"
	"net"
	"strings"
	"syscall"
	"unsafe"

	"lanshaper/internal/packet"
)

var (
	modShell32        = syscall.NewLazyDLL("shell32.dll")
	procIsUserAnAdmin = modShell32.NewProc("IsUserAnAdmin")

	modIPHlpAPI          = syscall.NewLazyDLL("iphlpapi.dll")
	procGetIpForwardTbl  = modIPHlpAPI.NewProc("GetIpForwardTable")
	procSendARP          = modIPHlpAPI.NewProc("SendARP")
	procGetIfEntry       = modIPHlpAPI.NewProc("GetIfEntry")
)

// mibIpForwardRow matches Windows MIB_IPFORWARDROW (14 x uint32 = 56 bytes).
type mibIpForwardRow struct {
	Dest      uint32
	Mask      uint32
	Policy    uint32
	NextHop   uint32
	IfIndex   uint32
	Type      uint32
	Proto     uint32
	Age       uint32
	NextHopAS uint32
	Metric1   uint32
	Metric2   uint32
	Metric3   uint32
	Metric4   uint32
	Metric5   uint32
}

// AdapterInfo describes a usable IPv4 LAN interface paired with its pcap device name and gateway.
type AdapterInfo struct {
	PcapName     string
	FriendlyName string
	Description  string
	LocalIP      packet.IPv4
	SubnetMask   packet.IPv4
	LocalMAC     packet.MAC
	GatewayIP    packet.IPv4
	GatewayMAC   packet.MAC
	CIDR         string
	IsPrimary    bool
	IfIndex      int
}

// mibIfRow matches Windows MIB_IFROW (860 bytes).
type mibIfRow struct {
	Name            [256]uint16
	Index           uint32
	Type            uint32
	Mtu             uint32
	Speed           uint32
	PhysAddrLen     uint32
	PhysAddr        [8]byte
	AdminStatus     uint32
	OperStatus      uint32
	LastChange      uint32
	InOctets        uint32
	InUcastPkts     uint32
	InNUcastPkts    uint32
	InDiscards      uint32
	InErrors        uint32
	InUnknownProtos uint32
	OutOctets       uint32
	OutUcastPkts    uint32
	OutNUcastPkts   uint32
	OutDiscards     uint32
	OutErrors       uint32
	OutQLen         uint32
	DescrLen        uint32
	Descr           [256]byte
}

// GetInterfaceOctets reads the cumulative received and transmitted bytes for ifIndex via GetIfEntry.
func GetInterfaceOctets(ifIndex int) (inOctets uint32, outOctets uint32, err error) {
	if ifIndex <= 0 {
		return 0, 0, fmt.Errorf("invalid interface index %d", ifIndex)
	}
	var row mibIfRow
	row.Index = uint32(ifIndex)
	r1, _, _ := procGetIfEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return 0, 0, fmt.Errorf("GetIfEntry(%d) failed: winerr=%d", ifIndex, r1)
	}
	return row.InOctets, row.OutOctets, nil
}

// IsAdmin reports whether the current process has Administrator privileges.
func IsAdmin() bool {
	if err := procIsUserAnAdmin.Find(); err != nil {
		return false
	}
	r1, _, _ := procIsUserAnAdmin.Call()
	return r1 != 0
}

// GetDefaultGateway returns the lowest-metric IPv4 default gateway (0.0.0.0/0) and its interface index.
func GetDefaultGateway() (packet.IPv4, uint32, error) {
	var size uint32
	r1, _, _ := procGetIpForwardTbl.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	const errorInsufficientBuffer = 122
	if r1 != errorInsufficientBuffer && r1 != 0 {
		return packet.IPv4{}, 0, fmt.Errorf("GetIpForwardTable size query failed: winerr=%d", r1)
	}
	if size < 4 {
		return packet.IPv4{}, 0, fmt.Errorf("GetIpForwardTable returned invalid size %d", size)
	}

	buf := make([]byte, size)
	r1, _, _ = procGetIpForwardTbl.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1)
	if r1 != 0 {
		return packet.IPv4{}, 0, fmt.Errorf("GetIpForwardTable failed: winerr=%d", r1)
	}

	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibIpForwardRow{})
	if uintptr(len(buf)) < 4+uintptr(numEntries)*rowSize {
		return packet.IPv4{}, 0, fmt.Errorf("GetIpForwardTable truncated buffer")
	}

	var bestIP packet.IPv4
	var bestIf uint32
	bestMetric := ^uint32(0)
	found := false

	base := unsafe.Add(unsafe.Pointer(&buf[0]), 4)
	for i := uint32(0); i < numEntries; i++ {
		row := (*mibIpForwardRow)(unsafe.Add(base, uintptr(i)*rowSize))
		if row.Dest == 0 && row.Mask == 0 && row.NextHop != 0 {
			if !found || row.Metric1 < bestMetric {
				bestMetric = row.Metric1
				bestIP = packet.IPv4FromUint32LE(row.NextHop)
				bestIf = row.IfIndex
				found = true
			}
		}
	}

	if !found {
		return packet.IPv4{}, 0, fmt.Errorf("no IPv4 default gateway found")
	}
	return bestIP, bestIf, nil
}

// SendARP resolves the MAC address of dstIP using the Windows IP Helper API.
func SendARP(dstIP, srcIP packet.IPv4) (packet.MAC, error) {
	var macBuf [8]byte
	macLen := uint32(6)
	r1, _, _ := procSendARP.Call(
		uintptr(dstIP.Uint32LE()),
		uintptr(srcIP.Uint32LE()),
		uintptr(unsafe.Pointer(&macBuf[0])),
		uintptr(unsafe.Pointer(&macLen)),
	)
	if r1 != 0 || macLen < 6 {
		return packet.MAC{}, fmt.Errorf("SendARP(%s) failed: winerr=%d", dstIP, r1)
	}
	var mac packet.MAC
	copy(mac[:], macBuf[:6])
	return mac, nil
}

// DiscoverAdapters correlates OS network interfaces with pcap capture devices and the default gateway.
func DiscoverAdapters(pcapDevs []PcapDevice) ([]AdapterInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("net.Interfaces: %w", err)
	}

	gwIP, gwIfIndex, gwErr := GetDefaultGateway()

	// Map IPv4 address -> pcap device
	pcapByIP := make(map[packet.IPv4]PcapDevice)
	for _, d := range pcapDevs {
		for _, a := range d.Addresses {
			if !a.IP.IsZero() {
				pcapByIP[a.IP] = d
			}
		}
	}

	var result []AdapterInfo
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(iface.HardwareAddr) != 6 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		var mac packet.MAC
		copy(mac[:], iface.HardwareAddr)

		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			var localIP packet.IPv4
			copy(localIP[:], v4)
			var mask packet.IPv4
			if len(ipNet.Mask) == 4 {
				copy(mask[:], ipNet.Mask)
			} else if len(ipNet.Mask) == 16 {
				copy(mask[:], ipNet.Mask[12:16])
			}

			pdev, matched := pcapByIP[localIP]
			if !matched {
				continue
			}

			ones, _ := ipNet.Mask.Size()
			netAddr := localIP
			for i := 0; i < 4; i++ {
				netAddr[i] &= mask[i]
			}
			cidr := fmt.Sprintf("%s/%d", netAddr.String(), ones)

			info := AdapterInfo{
				PcapName:     pdev.Name,
				FriendlyName: iface.Name,
				Description:  strings.TrimSpace(pdev.Description),
				LocalIP:      localIP,
				SubnetMask:   mask,
				LocalMAC:     mac,
				CIDR:         cidr,
				IfIndex:      iface.Index,
			}

			if gwErr == nil && uint32(iface.Index) == gwIfIndex {
				info.IsPrimary = true
				info.GatewayIP = gwIP
				if gwMAC, err := SendARP(gwIP, localIP); err == nil {
					info.GatewayMAC = gwMAC
				}
			}
			result = append(result, info)
		}
	}

	// Put primary adapter first.
	for i := range result {
		if result[i].IsPrimary && i > 0 {
			result[0], result[i] = result[i], result[0]
			break
		}
	}

	return result, nil
}
