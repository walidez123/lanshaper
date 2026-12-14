//go:build windows

package desktop

import (
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"lanshaper/internal/engine"
)

const (
	trayClassName      = "LanShaperTrayWindowClass"
	trayMutexName      = `Local\LanShaperSingleInstance`
	trayAdminMutexName = `Local\LanShaperAdminRunning`

	wmDestroy         = 0x0002
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmApp             = 0x8000
	wmTrayCallback    = wmApp + 1
	wmActivateApp     = wmApp + 2
	wmQuitForUpgrade  = wmApp + 3

	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205

	nimAdd    = 0x00000000
	nimDelete = 0x00000002
	nifMsg    = 0x00000001
	nifIcon   = 0x00000002
	nifTip    = 0x00000004

	mfString    = 0x00000000
	mfChecked   = 0x00000008
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmReturnCmd   = 0x0100
	tpmNonotify    = 0x0080

	cmdOpen        = 1001
	cmdMonitorAll  = 1002
	cmdRestoreAll  = 1003
	cmdExit        = 1004
	cmdProfileBase = 2000
)

var (
	modKernel32          = syscall.NewLazyDLL("kernel32.dll")
	procCreateMutexW     = modKernel32.NewProc("CreateMutexW")
	procOpenMutexW       = modKernel32.NewProc("OpenMutexW")
	procCloseHandle      = modKernel32.NewProc("CloseHandle")
	procGetModuleHandleW = modKernel32.NewProc("GetModuleHandleW")

	procRegisterClassExW          = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW           = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW            = modUser32.NewProc("DefWindowProcW")
	procDestroyWindow             = modUser32.NewProc("DestroyWindow")
	procPostQuitMessage           = modUser32.NewProc("PostQuitMessage")
	procGetMessageW               = modUser32.NewProc("GetMessageW")
	procTranslateMessage          = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW          = modUser32.NewProc("DispatchMessageW")
	procFindWindowW               = modUser32.NewProc("FindWindowW")
	procCreatePopupMenu           = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW               = modUser32.NewProc("AppendMenuW")
	procSetMenuDefault            = modUser32.NewProc("SetMenuDefaultItem")
	procTrackPopupMenu            = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu               = modUser32.NewProc("DestroyMenu")
	procGetCursorPos              = modUser32.NewProc("GetCursorPos")
	procChangeWindowMessageFilter = modUser32.NewProc("ChangeWindowMessageFilterEx")

	modShell32          = syscall.NewLazyDLL("shell32.dll")
	procShellNotifyIcon = modShell32.NewProc("Shell_NotifyIconW")

	singleInstanceHandle uintptr
	adminInstanceHandle  uintptr
)

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type point struct {
	X int32
	Y int32
}

type msg struct {
	HWnd    uintptr
	Message uint32
	_       uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
	_       uint32
}

// notifyIconDataW matches Windows x64 NOTIFYICONDATAW (976 bytes).
type notifyIconDataW struct {
	CbSize           uint32
	_                uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	_                uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UTimeoutOrVer    uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         [16]byte
	HBalloonIcon     uintptr
}

// WakeRunningAdmin checks if an elevated Admin instance of LanShaper is already running.
// If so, it signals that instance to open/focus its dashboard window and returns true.
func WakeRunningAdmin() bool {
	const synchronize = 0x00100000
	namePtr, _ := syscall.UTF16PtrFromString(trayAdminMutexName)
	h, _, _ := procOpenMutexW.Call(synchronize, 0, uintptr(unsafe.Pointer(namePtr)))
	if h == 0 {
		return false
	}
	_, _, _ = procCloseHandle.Call(h)

	clsPtr, _ := syscall.UTF16PtrFromString(trayClassName)
	existing, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(clsPtr)), 0)
	if existing != 0 {
		_, _, _ = procPostMessageW.Call(existing, wmActivateApp, 0, 0)
	}
	return true
}

// AcquireSingleInstance ensures only one GUI/tray instance runs at a time.
// An elevated Admin instance cleanly replaces any leftover non-admin instance.
func AcquireSingleInstance(isAdmin bool) bool {
	if WakeRunningAdmin() {
		return false
	}

	if isAdmin {
		// If a leftover non-admin tray instance exists, tell it to exit cleanly before we take over.
		clsPtr, _ := syscall.UTF16PtrFromString(trayClassName)
		existing, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(clsPtr)), 0)
		if existing != 0 {
			_, _, _ = procPostMessageW.Call(existing, wmQuitForUpgrade, 0, 0)
			time.Sleep(350 * time.Millisecond)
		}
		adminNamePtr, _ := syscall.UTF16PtrFromString(trayAdminMutexName)
		ah, _, _ := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(adminNamePtr)))
		adminInstanceHandle = ah
	}

	namePtr, _ := syscall.UTF16PtrFromString(trayMutexName)
	h, _, err := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	const errorAlreadyExists = syscall.Errno(183)
	if err == errorAlreadyExists && !isAdmin {
		clsPtr, _ := syscall.UTF16PtrFromString(trayClassName)
		existing, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(clsPtr)), 0)
		if existing != 0 {
			_, _, _ = procPostMessageW.Call(existing, wmActivateApp, 0, 0)
		}
		return false
	}
	singleInstanceHandle = h
	return true
}

// RunTrayApp runs the System Tray message loop on the calling OS thread and manages the on-demand WebView2 window.
func RunTrayApp(eng *engine.Engine, url string, startMinimized bool, onExit func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hIcon := createAppIcon()
	defer destroyAppIcon(hIcon)

	wm := newWindowManager(url, hIcon)

	var exitOnce sync.Once
	triggerExit := func(hwnd uintptr) {
		exitOnce.Do(func() {
			wm.Close()
			removeTrayIcon(hwnd)
			if onExit != nil {
				onExit()
			}
			_, _, _ = procDestroyWindow.Call(hwnd)
			_, _, _ = procPostQuitMessage.Call(0)
		})
	}

	wndProc := syscall.NewCallback(func(hwnd uintptr, uMsg uint32, wParam, lParam uintptr) uintptr {
		switch uMsg {
		case wmActivateApp:
			wm.OpenOrFocus()
			return 0
		case wmQuitForUpgrade:
			triggerExit(hwnd)
			return 0
		case wmTrayCallback:
			switch lParam {
			case wmLButtonUp, wmLButtonDblClk:
				wm.OpenOrFocus()
			case wmRButtonUp:
				showTrayMenu(hwnd, eng, wm, func() {
					triggerExit(hwnd)
				})
			}
			return 0
		case wmQueryEndSession:
			return 1
		case wmEndSession:
			if wParam != 0 {
				exitOnce.Do(func() {
					removeTrayIcon(hwnd)
					if onExit != nil {
						onExit()
					}
				})
			}
			return 0
		case wmDestroy:
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		}
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(uMsg), wParam, lParam)
		return r
	})

	clsPtr, _ := syscall.UTF16PtrFromString(trayClassName)
	wcx := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   wndProc,
		HInstance:     hInst,
		HIcon:         hIcon,
		HIconSm:       hIcon,
		LpszClassName: clsPtr,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wcx)))

	titlePtr, _ := syscall.UTF16PtrFromString("LanShaper Tray Host")
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		0,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)

	// Allow non-elevated double-click launches to send wmActivateApp to an elevated tray window.
	if hwnd != 0 && procChangeWindowMessageFilter.Find() == nil {
		const msgfltAllow = 1
		_, _, _ = procChangeWindowMessageFilter.Call(hwnd, wmActivateApp, msgfltAllow, 0)
	}

	addTrayIcon(hwnd, hIcon)
	if !startMinimized {
		wm.OpenOrFocus()
	}

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func addTrayIcon(hwnd, hIcon uintptr) {
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	nid.UFlags = nifMsg | nifIcon | nifTip
	nid.UCallbackMessage = wmTrayCallback
	nid.HIcon = hIcon
	tip, _ := syscall.UTF16FromString("LanShaper — Click to open dashboard")
	copy(nid.SzTip[:], tip)
	_, _, _ = procShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
}

func removeTrayIcon(hwnd uintptr) {
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	_, _, _ = procShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func showTrayMenu(hwnd uintptr, eng *engine.Engine, wm *windowManager, doExit func()) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendItem := func(flags uint32, id uintptr, label string) {
		if flags&mfSeparator != 0 {
			_, _, _ = procAppendMenuW.Call(hMenu, uintptr(mfSeparator), 0, 0)
			return
		}
		p, _ := syscall.UTF16PtrFromString(label)
		_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), id, uintptr(unsafe.Pointer(p)))
	}

	appendItem(mfString, cmdOpen, "Open LanShaper")
	_, _, _ = procSetMenuDefault.Call(hMenu, cmdOpen, 0)
	appendItem(mfSeparator, 0, "")

	st := eng.Status()
	profileMap := make(map[int]string, len(st.Profiles))
	for i, p := range st.Profiles {
		flags := uint32(mfString)
		if p.Active {
			flags |= mfChecked
		}
		id := cmdProfileBase + i
		profileMap[id] = p.Name
		appendItem(flags, uintptr(id), fmt.Sprintf("Profile: %s (%d)", p.Name, p.RuleCount))
	}

	appendItem(mfSeparator, 0, "")
	monFlags := uint32(mfString)
	if st.MonitoringAll {
		monFlags |= mfChecked
	}
	appendItem(monFlags, cmdMonitorAll, "Monitor All Usage")
	appendItem(mfString, cmdRestoreAll, "Restore All (Pause Limits)")
	appendItem(mfSeparator, 0, "")
	appendItem(mfString, cmdExit, "Exit (Restore ARP && Quit)")

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(hwnd)

	sel, _, _ := procTrackPopupMenu.Call(
		hMenu,
		tpmRightButton|tpmReturnCmd|tpmNonotify,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		hwnd,
		0,
	)

	cmd := int(sel)
	switch {
	case cmd == cmdOpen:
		wm.OpenOrFocus()
	case cmd == cmdMonitorAll:
		_ = eng.SetMonitorAll(!st.MonitoringAll)
	case cmd == cmdRestoreAll:
		_ = eng.RestoreAll()
	case cmd == cmdExit:
		doExit()
	case cmd >= cmdProfileBase:
		if profName, ok := profileMap[cmd]; ok {
			_ = eng.SwitchProfile(profName)
		}
	}
}
