//go:build windows

package desktop

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2"
)

var (
	modDwmapi                = syscall.NewLazyDLL("dwmapi.dll")
	procDwmSetWindowAttr     = modDwmapi.NewProc("DwmSetWindowAttribute")
	procShowWindow           = modUser32.NewProc("ShowWindow")
	procSetForegroundWindow  = modUser32.NewProc("SetForegroundWindow")
	procSendMessageW         = modUser32.NewProc("SendMessageW")
	procPostMessageW         = modUser32.NewProc("PostMessageW")
)

const (
	swRestore = 9
	wmClose   = 0x0010
	wmSetIcon = 0x0080
)

type windowManager struct {
	mu      sync.Mutex
	opening bool
	hwnd    uintptr
	url     string
	hIcon   uintptr
}

func newWindowManager(url string, hIcon uintptr) *windowManager {
	return &windowManager{
		url:   url,
		hIcon: hIcon,
	}
}

// OpenOrFocus opens the native WebView2 dashboard window on demand, or focuses it if already open.
// When closed by the user, WebView2 is completely destroyed so zero browser RAM remains in the background.
func (wm *windowManager) OpenOrFocus() {
	wm.mu.Lock()
	if wm.hwnd != 0 {
		hwnd := wm.hwnd
		wm.mu.Unlock()
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
		_, _, _ = procSetForegroundWindow.Call(hwnd)
		return
	}
	if wm.opening {
		wm.mu.Unlock()
		return
	}
	wm.opening = true
	wm.mu.Unlock()

	go wm.runWindow()
}

func (wm *windowManager) Close() {
	wm.mu.Lock()
	hwnd := wm.hwnd
	wm.mu.Unlock()
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
}

func (wm *windowManager) runWindow() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		localAppData = os.TempDir()
	}
	dataPath := filepath.Join(localAppData, "LanShaper", "WebView2")
	_ = os.MkdirAll(dataPath, 0o755)

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  "LanShaper — LAN Bandwidth Control",
			Width:  1240,
			Height: 790,
			Center: true,
		},
	})

	if w == nil {
		wm.mu.Lock()
		wm.opening = false
		wm.mu.Unlock()
		// Fallback to browser only if WebView2 runtime fails to initialize.
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", wm.url).Start()
		return
	}

	hwnd := uintptr(w.Window())
	if hwnd != 0 {
		enableDarkTitleBar(hwnd)
		if wm.hIcon != 0 {
			_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, 0, wm.hIcon)
			_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, 1, wm.hIcon)
		}
	}

	wm.mu.Lock()
	wm.hwnd = hwnd
	wm.opening = false
	wm.mu.Unlock()

	w.Navigate(wm.url)
	w.Run()
	w.Destroy()

	wm.mu.Lock()
	wm.hwnd = 0
	wm.mu.Unlock()
}

func enableDarkTitleBar(hwnd uintptr) {
	if procDwmSetWindowAttr.Find() != nil {
		return
	}
	var enabled int32 = 1
	// Attribute 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Windows 11 / 10 20H1+), fallback 19 for older 10.
	const dwmwaUseImmersiveDarkMode = 20
	const dwmwaUseImmersiveDarkModeLegacy = 19
	r1, _, _ := procDwmSetWindowAttr.Call(hwnd, dwmwaUseImmersiveDarkMode, uintptr(unsafe.Pointer(&enabled)), 4)
	if r1 != 0 {
		_, _, _ = procDwmSetWindowAttr.Call(hwnd, dwmwaUseImmersiveDarkModeLegacy, uintptr(unsafe.Pointer(&enabled)), 4)
	}
}
