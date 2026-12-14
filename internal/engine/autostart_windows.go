//go:build windows

package engine

import (
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

const autoStartTaskName = "LanShaperAutoStart"

func runHiddenCmd(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	return cmd.CombinedOutput()
}

// IsAutoStartEnabled checks whether the elevated Windows logon task exists.
func IsAutoStartEnabled() bool {
	_, err := runHiddenCmd("schtasks", "/Query", "/TN", autoStartTaskName)
	return err == nil
}

// SetAutoStart creates or removes the elevated logon Scheduled Task that starts LanShaper minimized in the tray.
func SetAutoStart(enabled bool, exePath string) error {
	if enabled {
		if strings.TrimSpace(exePath) == "" {
			return fmt.Errorf("cannot determine executable path for auto-start")
		}
		tr := fmt.Sprintf(`"%s" --minimized`, exePath)
		out, err := runHiddenCmd("schtasks", "/Create", "/TN", autoStartTaskName, "/TR", tr, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F")
		if err != nil {
			return fmt.Errorf("failed to enable Start with Windows: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	out, err := runHiddenCmd("schtasks", "/Delete", "/TN", autoStartTaskName, "/F")
	if err != nil && IsAutoStartEnabled() {
		return fmt.Errorf("failed to disable Start with Windows: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
