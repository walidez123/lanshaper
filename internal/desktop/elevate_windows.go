//go:build windows

package desktop

import (
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var procShellExecuteW = modShell32.NewProc("ShellExecuteW")

// RelaunchAsAdmin prompts UAC elevation via ShellExecuteW("runas") for the current executable.
// Returns true if the elevated child process was launched (caller should exit immediately).
func RelaunchAsAdmin(extraArgs []string) bool {
	exePath, err := os.Executable()
	if err != nil || exePath == "" {
		return false
	}

	verbPtr, _ := syscall.UTF16PtrFromString("runas")
	filePtr, _ := syscall.UTF16PtrFromString(exePath)

	var argParts []string
	for _, a := range extraArgs {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if strings.ContainsAny(a, " \t") {
			argParts = append(argParts, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
		} else {
			argParts = append(argParts, a)
		}
	}
	var paramsPtr uintptr
	if len(argParts) > 0 {
		p, _ := syscall.UTF16PtrFromString(strings.Join(argParts, " "))
		paramsPtr = uintptr(unsafe.Pointer(p))
	}

	const swShowNormal = 1
	r1, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(filePtr)),
		paramsPtr,
		0,
		swShowNormal,
	)
	return r1 > 32
}
