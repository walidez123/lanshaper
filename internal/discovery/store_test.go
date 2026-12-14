package discovery

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStoreProfilesAndLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lanshaper-config.json")

	// Simulate legacy config file containing only devices (no profiles key).
	legacyJSON := `{"devices":{"aa:bb:cc:11:22:33":{"nickname":"Living Room Phone","detectedType":"Phone"}}}`
	if err := os.WriteFile(path, []byte(legacyJSON), 0o644); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	st, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	if st.ActiveProfile() != "Default" {
		t.Fatalf("expected ActiveProfile=Default, got %q", st.ActiveProfile())
	}
	dev, ok := st.Get("AA-BB-CC-11-22-33")
	if !ok || dev.Nickname != "Living Room Phone" {
		t.Fatalf("legacy device lost on migration: %+v ok=%v", dev, ok)
	}

	profs := st.ListProfiles()
	if len(profs) != 3 || profs[0].Name != "Default" || !profs[0].Active || profs[1].Name != "Gaming" || profs[2].Name != "Night" {
		t.Fatalf("unexpected seeded profiles: %+v", profs)
	}

	// Create custom profile and save rule.
	if err := st.CreateProfile("Study"); err != nil {
		t.Fatalf("CreateProfile failed: %v", err)
	}
	if err := st.SetActiveProfile("Study"); err != nil {
		t.Fatalf("SetActiveProfile failed: %v", err)
	}
	if err := st.SetProfileRule("Study", "AA-BB-CC-11-22-33", ProfileRule{DownloadLimitKBps: 512, UploadLimitKBps: 128}); err != nil {
		t.Fatalf("SetProfileRule failed: %v", err)
	}

	// Reload from disk and verify.
	st2, err := NewStore(path)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if st2.ActiveProfile() != "Study" {
		t.Fatalf("expected persisted active profile Study, got %q", st2.ActiveProfile())
	}
	rules := st2.GetProfileRules("Study")
	r, exists := rules["aa:bb:cc:11:22:33"]
	if !exists || r.DownloadLimitKBps != 512 || r.UploadLimitKBps != 128 {
		t.Fatalf("expected persisted rule (512/128), got %+v exists=%v", r, exists)
	}

	// Clearing rule removes it cleanly.
	if err := st2.SetProfileRule("Study", "aa:bb:cc:11:22:33", ProfileRule{}); err != nil {
		t.Fatalf("clear rule failed: %v", err)
	}
	if len(st2.GetProfileRules("Study")) != 0 {
		t.Fatalf("expected empty Study rules after clear")
	}

	// Cannot delete Default; deleting active Study falls back to Default.
	if err := st2.DeleteProfile("Default"); err == nil {
		t.Fatalf("expected error deleting Default profile")
	}
	if err := st2.DeleteProfile("Study"); err != nil {
		t.Fatalf("DeleteProfile(Study) failed: %v", err)
	}
	if st2.ActiveProfile() != "Default" {
		t.Fatalf("expected fallback to Default, got %q", st2.ActiveProfile())
	}
}
