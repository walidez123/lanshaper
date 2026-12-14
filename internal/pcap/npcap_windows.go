//go:build windows

package pcap

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"lanshaper/internal/packet"
)

const (
	npcapDir        = `C:\Windows\System32\Npcap`
	npcapDLLPath    = `C:\Windows\System32\Npcap\wpcap.dll`
	winpcapDLLPath  = `C:\Windows\System32\wpcap.dll`
	pcapErrBufSize  = 256
	defaultSnapLen  = 65536
	defaultTimeout  = 10 // ms
	defaultBufBytes = 8 * 1024 * 1024
)

var (
	modKernel32           = syscall.NewLazyDLL("kernel32.dll")
	procSetDllDirW        = modKernel32.NewProc("SetDllDirectoryW")
	procGetCurrentProcess = modKernel32.NewProc("GetCurrentProcess")
	procReadProcessMemory = modKernel32.NewProc("ReadProcessMemory")
	procLstrlenA          = modKernel32.NewProc("lstrlenA")
)

// DriverInfo describes the detected Windows packet capture driver.
type DriverInfo struct {
	Name      string `json:"name"`
	DLLPath   string `json:"dllPath"`
	IsLegacy  bool   `json:"isLegacy"`
	Available bool   `json:"available"`
	Error     string `json:"error,omitempty"`
}

// PcapAddress holds an IPv4 address + netmask reported by pcap_findalldevs.
type PcapAddress struct {
	IP      packet.IPv4
	Netmask packet.IPv4
}

// PcapDevice describes an adapter reported by pcap_findalldevs.
type PcapDevice struct {
	Name        string
	Description string
	Addresses   []PcapAddress
}

// PacketIO abstracts live Npcap/WinPcap I/O so upper layers can be tested with mocks.
type PacketIO interface {
	ReadPacket() ([]byte, bool, error)
	SendPacket(data []byte) error
	Close()
}

// Windows x64 (LLP64) C structs — timeval uses 32-bit int32 for long!
type pcapPkthdr struct {
	TvSec  int32
	TvUsec int32
	Caplen uint32
	Len    uint32
}

type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   *pcapAddr
	Flags       uint32
	_           uint32
}

type pcapAddr struct {
	Next      *pcapAddr
	Addr      *rawSockaddrIn
	Netmask   *rawSockaddrIn
	Broadaddr *rawSockaddrIn
	Dstaddr   *rawSockaddrIn
}

type rawSockaddrIn struct {
	Family uint16
	Port   uint16
	Addr   [4]byte
	Zero   [8]byte
}

type bpfProgram struct {
	BfLen   uint32
	_       uint32
	BfInsns uintptr
}

// Driver wraps dynamically loaded wpcap.dll procedures.
type Driver struct {
	info DriverInfo
	dll  *syscall.DLL

	pcapFindAllDevs      *syscall.Proc
	pcapFreeAllDevs      *syscall.Proc
	pcapCreate           *syscall.Proc
	pcapSetSnaplen       *syscall.Proc
	pcapSetPromisc       *syscall.Proc
	pcapSetImmediateMode *syscall.Proc
	pcapSetTimeout       *syscall.Proc
	pcapSetBufferSize    *syscall.Proc
	pcapActivate         *syscall.Proc
	pcapOpenLive         *syscall.Proc
	pcapSetBuff          *syscall.Proc
	pcapSetMinToCopy     *syscall.Proc
	pcapCompile          *syscall.Proc
	pcapSetFilter        *syscall.Proc
	pcapFreecode         *syscall.Proc
	pcapNextEx           *syscall.Proc
	pcapSendPacket       *syscall.Proc
	pcapBreakLoop        *syscall.Proc
	pcapClose            *syscall.Proc
	pcapGetErr           *syscall.Proc
}

// LoadDriver loads Npcap (preferred) or falls back to legacy WinPcap if installed.
func LoadDriver() (*Driver, DriverInfo) {
	if _, err := os.Stat(npcapDLLPath); err == nil {
		if ptr, err := syscall.UTF16PtrFromString(npcapDir); err == nil {
			_, _, _ = procSetDllDirW.Call(uintptr(unsafe.Pointer(ptr)))
		}
		dll, err := syscall.LoadDLL(npcapDLLPath)
		if err == nil {
			d, info := initDriver(dll, DriverInfo{
				Name:      "Npcap",
				DLLPath:   npcapDLLPath,
				IsLegacy:  false,
				Available: true,
			})
			if info.Available {
				return d, info
			}
		}
	}

	if _, err := os.Stat(winpcapDLLPath); err == nil {
		dll, err := syscall.LoadDLL(winpcapDLLPath)
		if err == nil {
			d, info := initDriver(dll, DriverInfo{
				Name:      "WinPcap (Legacy 4.1.x)",
				DLLPath:   winpcapDLLPath,
				IsLegacy:  true,
				Available: true,
			})
			if info.Available {
				return d, info
			}
			return nil, info
		}
		return nil, DriverInfo{
			Name:      "WinPcap",
			DLLPath:   winpcapDLLPath,
			IsLegacy:  true,
			Available: false,
			Error:     fmt.Sprintf("Failed to load wpcap.dll: %v", err),
		}
	}

	return nil, DriverInfo{
		Name:      "Not Installed",
		Available: false,
		Error:     "Neither Npcap nor WinPcap was found. Install Npcap from https://npcap.com to capture and shape LAN packets.",
	}
}

func initDriver(dll *syscall.DLL, info DriverInfo) (*Driver, DriverInfo) {
	d := &Driver{info: info, dll: dll}
	req := func(name string) (*syscall.Proc, error) {
		p, err := dll.FindProc(name)
		if err != nil {
			return nil, fmt.Errorf("missing export %s in %s: %w", name, info.DLLPath, err)
		}
		return p, nil
	}

	var err error
	if d.pcapFindAllDevs, err = req("pcap_findalldevs"); err != nil {
		info.Available = false
		info.Error = err.Error()
		return nil, info
	}
	if d.pcapFreeAllDevs, err = req("pcap_freealldevs"); err != nil {
		info.Available = false
		info.Error = err.Error()
		return nil, info
	}
	if d.pcapOpenLive, err = req("pcap_open_live"); err != nil {
		info.Available = false
		info.Error = err.Error()
		return nil, info
	}
	if d.pcapCompile, err = req("pcap_compile"); err != nil {
		info.Available = false
		info.Error = err.Error()
		return nil, info
	}
	if d.pcapSetFilter, err = req("pcap_setfilter"); err != nil {
		info.Available = false
		info.Error = err.Error()
		return nil, info
	}
	if d.pcapFreecode, err = req("pcap_freecode"); err != nil {
		info.Available = false
		info.Error = err.Error()
		return nil, info
	}
	if d.pcapNextEx, err = req("pcap_next_ex"); err != nil {
		info.Available = false
		info.Error = err.Error()
		return nil, info
	}
	if d.pcapSendPacket, err = req("pcap_sendpacket"); err != nil {
		info.Available = false
		info.Error = err.Error()
		return nil, info
	}
	if d.pcapClose, err = req("pcap_close"); err != nil {
		info.Available = false
		info.Error = err.Error()
		return nil, info
	}
	if d.pcapGetErr, err = req("pcap_geterr"); err != nil {
		info.Available = false
		info.Error = err.Error()
		return nil, info
	}

	// Optional modern Npcap / WinPcap extensions.
	d.pcapCreate, _ = dll.FindProc("pcap_create")
	d.pcapSetSnaplen, _ = dll.FindProc("pcap_set_snaplen")
	d.pcapSetPromisc, _ = dll.FindProc("pcap_set_promisc")
	d.pcapSetImmediateMode, _ = dll.FindProc("pcap_set_immediate_mode")
	d.pcapSetTimeout, _ = dll.FindProc("pcap_set_timeout")
	d.pcapSetBufferSize, _ = dll.FindProc("pcap_set_buffer_size")
	d.pcapActivate, _ = dll.FindProc("pcap_activate")
	d.pcapSetBuff, _ = dll.FindProc("pcap_setbuff")
	d.pcapSetMinToCopy, _ = dll.FindProc("pcap_setmintocopy")
	d.pcapBreakLoop, _ = dll.FindProc("pcap_breakloop")

	return d, info
}

func (d *Driver) Info() DriverInfo {
	return d.info
}

// FindAllDevs enumerates available capture interfaces via pcap_findalldevs.
func (d *Driver) FindAllDevs() ([]PcapDevice, error) {
	var alldevs *pcapIf
	errbuf := make([]byte, pcapErrBufSize)

	r1, _, _ := d.pcapFindAllDevs.Call(
		uintptr(unsafe.Pointer(&alldevs)),
		uintptr(unsafe.Pointer(&errbuf[0])),
	)
	if int32(r1) != 0 {
		return nil, fmt.Errorf("pcap_findalldevs failed: %s", cStringToGo(&errbuf[0]))
	}
	if alldevs == nil {
		return nil, nil
	}
	defer d.pcapFreeAllDevs.Call(uintptr(unsafe.Pointer(alldevs)))

	var out []PcapDevice
	for cur := alldevs; cur != nil; cur = cur.Next {
		dev := PcapDevice{
			Name:        cStringToGo(cur.Name),
			Description: cStringToGo(cur.Description),
		}
		for addr := cur.Addresses; addr != nil; addr = addr.Next {
			const afInet = 2
			if addr.Addr != nil && addr.Addr.Family == afInet {
				var pa PcapAddress
				pa.IP = packet.IPv4(addr.Addr.Addr)
				if addr.Netmask != nil && addr.Netmask.Family == afInet {
					pa.Netmask = packet.IPv4(addr.Netmask.Addr)
				}
				dev.Addresses = append(dev.Addresses, pa)
			}
		}
		out = append(out, dev)
	}
	return out, nil
}

// Handle represents an active pcap capture/injection handle.
type Handle struct {
	drv    *Driver
	handle uintptr

	sendMu  sync.Mutex
	closeMu sync.Mutex
	closed  bool
}

// Open opens a capture handle in non-promiscuous mode with immediate delivery and an optional BPF filter.
func (d *Driver) Open(deviceName string, netmask packet.IPv4, bpfFilter string) (*Handle, error) {
	devCStr, err := syscall.BytePtrFromString(deviceName)
	if err != nil {
		return nil, fmt.Errorf("invalid device name: %w", err)
	}
	errbuf := make([]byte, pcapErrBufSize)
	var handle uintptr

	if !d.info.IsLegacy &&
		d.pcapCreate != nil &&
		d.pcapSetSnaplen != nil &&
		d.pcapSetPromisc != nil &&
		d.pcapSetImmediateMode != nil &&
		d.pcapSetTimeout != nil &&
		d.pcapSetBufferSize != nil &&
		d.pcapActivate != nil {

		r1, _, _ := d.pcapCreate.Call(
			uintptr(unsafe.Pointer(devCStr)),
			uintptr(unsafe.Pointer(&errbuf[0])),
		)
		if r1 == 0 {
			return nil, fmt.Errorf("pcap_create failed: %s", cStringToGo(&errbuf[0]))
		}
		handle = r1

		_, _, _ = d.pcapSetSnaplen.Call(handle, uintptr(defaultSnapLen))
		_, _, _ = d.pcapSetPromisc.Call(handle, 0)
		_, _, _ = d.pcapSetImmediateMode.Call(handle, 1)
		_, _, _ = d.pcapSetTimeout.Call(handle, uintptr(defaultTimeout))
		_, _, _ = d.pcapSetBufferSize.Call(handle, uintptr(defaultBufBytes))

		actRc, _, _ := d.pcapActivate.Call(handle)
		if int32(actRc) < 0 {
			msg := d.getErr(handle)
			d.pcapClose.Call(handle)
			return nil, fmt.Errorf("pcap_activate failed (rc=%d): %s", int32(actRc), msg)
		}
	} else {
		r1, _, _ := d.pcapOpenLive.Call(
			uintptr(unsafe.Pointer(devCStr)),
			uintptr(defaultSnapLen),
			0, // non-promiscuous
			uintptr(defaultTimeout),
			uintptr(unsafe.Pointer(&errbuf[0])),
		)
		if r1 == 0 {
			return nil, fmt.Errorf("pcap_open_live failed: %s", cStringToGo(&errbuf[0]))
		}
		handle = r1
		if d.pcapSetBuff != nil {
			_, _, _ = d.pcapSetBuff.Call(handle, uintptr(defaultBufBytes))
		}
		if d.pcapSetMinToCopy != nil {
			_, _, _ = d.pcapSetMinToCopy.Call(handle, 0)
		}
	}

	h := &Handle{drv: d, handle: handle}
	if bpfFilter != "" {
		if err := h.setFilter(bpfFilter, netmask); err != nil {
			h.Close()
			return nil, err
		}
	}
	return h, nil
}

func (h *Handle) setFilter(expr string, netmask packet.IPv4) error {
	cExpr, err := syscall.BytePtrFromString(expr)
	if err != nil {
		return fmt.Errorf("invalid BPF filter: %w", err)
	}
	var prog bpfProgram
	// Using netmask.Uint32LE() matches Windows socket sin_addr uint32 byte order.
	maskVal := netmask.Uint32LE()

	rc, _, _ := h.drv.pcapCompile.Call(
		h.handle,
		uintptr(unsafe.Pointer(&prog)),
		uintptr(unsafe.Pointer(cExpr)),
		1, // optimize
		uintptr(maskVal),
	)
	if int32(rc) < 0 {
		return fmt.Errorf("pcap_compile(%q) failed: %s", expr, h.drv.getErr(h.handle))
	}
	defer h.drv.pcapFreecode.Call(uintptr(unsafe.Pointer(&prog)))

	rc, _, _ = h.drv.pcapSetFilter.Call(h.handle, uintptr(unsafe.Pointer(&prog)))
	if int32(rc) < 0 {
		return fmt.Errorf("pcap_setfilter(%q) failed: %s", expr, h.drv.getErr(h.handle))
	}
	return nil
}

// ReadPacket reads the next packet. The returned slice is only valid until the next ReadPacket call.
func (h *Handle) ReadPacket() ([]byte, bool, error) {
	h.closeMu.Lock()
	if h.closed || h.handle == 0 {
		h.closeMu.Unlock()
		return nil, false, errors.New("pcap handle closed")
	}
	handle := h.handle
	h.closeMu.Unlock()

	var hdr *pcapPkthdr
	var dataPtr *byte

	rc, _, _ := h.drv.pcapNextEx.Call(
		handle,
		uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&dataPtr)),
	)

	switch int32(rc) {
	case 1:
		if hdr == nil || dataPtr == nil || hdr.Caplen == 0 {
			return nil, false, nil
		}
		return unsafe.Slice(dataPtr, int(hdr.Caplen)), true, nil
	case 0:
		return nil, false, nil // read timeout
	case -2:
		return nil, false, errors.New("pcap_breakloop called")
	default:
		return nil, false, fmt.Errorf("pcap_next_ex error (rc=%d): %s", int32(rc), h.drv.getErr(handle))
	}
}

// SendPacket transmits a raw Ethernet frame. Safe for concurrent callers.
func (h *Handle) SendPacket(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	h.closeMu.Lock()
	if h.closed || h.handle == 0 {
		h.closeMu.Unlock()
		return errors.New("pcap handle closed")
	}
	handle := h.handle
	h.closeMu.Unlock()

	h.sendMu.Lock()
	defer h.sendMu.Unlock()

	rc, _, _ := h.drv.pcapSendPacket.Call(
		handle,
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
	)
	if int32(rc) != 0 {
		return fmt.Errorf("pcap_sendpacket failed: %s", h.drv.getErr(handle))
	}
	return nil
}

// BreakLoop signals a blocked ReadPacket call to return immediately.
func (h *Handle) BreakLoop() {
	h.closeMu.Lock()
	defer h.closeMu.Unlock()
	if !h.closed && h.handle != 0 && h.drv.pcapBreakLoop != nil {
		_, _, _ = h.drv.pcapBreakLoop.Call(h.handle)
	}
}

// Close closes the pcap handle cleanly.
func (h *Handle) Close() {
	h.closeMu.Lock()
	if h.closed || h.handle == 0 {
		h.closeMu.Unlock()
		return
	}
	h.closed = true
	handle := h.handle
	h.handle = 0
	h.closeMu.Unlock()

	if h.drv.pcapBreakLoop != nil {
		_, _, _ = h.drv.pcapBreakLoop.Call(handle)
	}
	h.sendMu.Lock()
	_, _, _ = h.drv.pcapClose.Call(handle)
	h.sendMu.Unlock()
}

func (d *Driver) getErr(handle uintptr) string {
	if handle == 0 || d.pcapGetErr == nil {
		return ""
	}
	ptr, _, _ := d.pcapGetErr.Call(handle)
	if ptr == 0 {
		return ""
	}
	n, _, _ := procLstrlenA.Call(ptr)
	if int32(n) <= 0 {
		return ""
	}
	if n > 1024 {
		n = 1024
	}
	buf := make([]byte, n)
	hProc, _, _ := procGetCurrentProcess.Call()
	var read uintptr
	ok, _, _ := procReadProcessMemory.Call(
		hProc,
		ptr,
		uintptr(unsafe.Pointer(&buf[0])),
		n,
		uintptr(unsafe.Pointer(&read)),
	)
	if ok == 0 || read == 0 {
		return ""
	}
	return string(buf[:read])
}

func cStringToGo(p *byte) string {
	if p == nil {
		return ""
	}
	const maxLen = 1024
	buf := make([]byte, 0, 64)
	for i := 0; i < maxLen; i++ {
		b := *(*byte)(unsafe.Add(unsafe.Pointer(p), i))
		if b == 0 {
			break
		}
		buf = append(buf, b)
	}
	return string(buf)
}
