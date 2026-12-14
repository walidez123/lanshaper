package discovery

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// SavedDevice holds persisted user preferences and learned device identity for a MAC address.
type SavedDevice struct {
	Nickname          string `json:"nickname,omitempty"`
	DownloadLimitKBps int64  `json:"downloadLimitKBps,omitempty"`
	UploadLimitKBps   int64  `json:"uploadLimitKBps,omitempty"`
	DHCPHostname      string `json:"dhcpHostname,omitempty"`
	DHCPVendorClass   string `json:"dhcpVendorClass,omitempty"`
	DetectedModel     string `json:"detectedModel,omitempty"`
	DetectedType      string `json:"detectedType,omitempty"`
}

// ProfileRule defines the saved speed caps or block state for one MAC inside a profile.
type ProfileRule struct {
	DownloadLimitKBps int64 `json:"downloadLimitKBps,omitempty"`
	UploadLimitKBps   int64 `json:"uploadLimitKBps,omitempty"`
	Blocked           bool  `json:"blocked,omitempty"`
}

// IsActive reports whether the rule enforces any bandwidth limit or block.
func (r ProfileRule) IsActive() bool {
	return r.Blocked || r.DownloadLimitKBps > 0 || r.UploadLimitKBps > 0
}

// ProfileSummary summarizes a named profile for the UI and tray menu.
type ProfileSummary struct {
	Name      string `json:"name"`
	RuleCount int    `json:"ruleCount"`
	Active    bool   `json:"active"`
}

type configFile struct {
	ActiveProfile string                            `json:"activeProfile"`
	Devices       map[string]SavedDevice            `json:"devices"`
	Profiles      map[string]map[string]ProfileRule `json:"profiles"`
}

// Store persists per-MAC nicknames, learned model/type metadata, and named bandwidth profiles to a JSON file.
type Store struct {
	path string
	mu   sync.Mutex
	data configFile
}

// NewStore loads existing configuration from path (missing file seeds Default/Gaming/Night profiles).
func NewStore(path string) (*Store, error) {
	s := &Store{
		path: path,
		data: configFile{
			ActiveProfile: "Default",
			Devices:       make(map[string]SavedDevice),
			Profiles:      make(map[string]map[string]ProfileRule),
		},
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			s.seedDefaultsLocked()
			return s, nil
		}
		s.seedDefaultsLocked()
		return s, err
	}

	var parsed configFile
	if err := json.Unmarshal(raw, &parsed); err == nil {
		if parsed.Devices != nil {
			s.data.Devices = parsed.Devices
		}
		if parsed.Profiles != nil {
			s.data.Profiles = parsed.Profiles
		}
		// Preserve explicit "" (paused) if profiles already exist; otherwise seed defaults.
		if len(s.data.Profiles) > 0 {
			s.data.ActiveProfile = parsed.ActiveProfile
		}
	}

	s.seedDefaultsLocked()
	return s, nil
}

func (s *Store) seedDefaultsLocked() {
	if s.data.Devices == nil {
		s.data.Devices = make(map[string]SavedDevice)
	}
	if s.data.Profiles == nil {
		s.data.Profiles = make(map[string]map[string]ProfileRule)
	}
	if len(s.data.Profiles) == 0 {
		s.data.Profiles["Default"] = make(map[string]ProfileRule)
		s.data.Profiles["Gaming"] = make(map[string]ProfileRule)
		s.data.Profiles["Night"] = make(map[string]ProfileRule)
		s.data.ActiveProfile = "Default"
		return
	}
	for name, rules := range s.data.Profiles {
		if rules == nil {
			s.data.Profiles[name] = make(map[string]ProfileRule)
		}
	}
	if s.data.ActiveProfile != "" {
		if _, ok := s.data.Profiles[s.data.ActiveProfile]; !ok {
			if _, hasDef := s.data.Profiles["Default"]; hasDef {
				s.data.ActiveProfile = "Default"
			} else {
				for k := range s.data.Profiles {
					s.data.ActiveProfile = k
					break
				}
			}
		}
	}
}

// Get returns a copy of any saved preferences for the given MAC address.
func (s *Store) Get(mac string) (SavedDevice, bool) {
	key := NormalizeMACKey(mac)
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data.Devices[key]
	return v, ok
}

// Upsert saves preferences for a MAC address atomically to disk.
func (s *Store) Upsert(mac string, dev SavedDevice) error {
	key := NormalizeMACKey(mac)
	s.mu.Lock()
	defer s.mu.Unlock()

	if dev.Nickname == "" &&
		dev.DownloadLimitKBps <= 0 &&
		dev.UploadLimitKBps <= 0 &&
		dev.DHCPHostname == "" &&
		dev.DHCPVendorClass == "" &&
		dev.DetectedModel == "" &&
		dev.DetectedType == "" {
		delete(s.data.Devices, key)
	} else {
		s.data.Devices[key] = dev
	}
	return s.saveLocked()
}

// ActiveProfile returns the currently active profile name ("" means paused).
func (s *Store) ActiveProfile() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.ActiveProfile
}

// SetActiveProfile activates a profile ("" pauses profiles without deleting rules).
func (s *Store) SetActiveProfile(name string) error {
	trimmed := strings.TrimSpace(name)
	s.mu.Lock()
	defer s.mu.Unlock()

	if trimmed != "" {
		if _, ok := s.data.Profiles[trimmed]; !ok {
			return fmt.Errorf("profile %q not found", trimmed)
		}
	}
	s.data.ActiveProfile = trimmed
	return s.saveLocked()
}

// ListProfiles returns all profiles sorted with Default, Gaming, Night first, then alphabetically.
func (s *Store) ListProfiles() []ProfileSummary {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]ProfileSummary, 0, len(s.data.Profiles))
	for name, rules := range s.data.Profiles {
		count := 0
		for _, r := range rules {
			if r.IsActive() {
				count++
			}
		}
		out = append(out, ProfileSummary{
			Name:      name,
			RuleCount: count,
			Active:    name == s.data.ActiveProfile,
		})
	}
	orderRank := func(n string) int {
		switch n {
		case "Default":
			return 0
		case "Gaming":
			return 1
		case "Night":
			return 2
		default:
			return 3
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := orderRank(out[i].Name), orderRank(out[j].Name)
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// CreateProfile creates a new empty profile.
func (s *Store) CreateProfile(name string) error {
	trimmed := strings.TrimSpace(name)
	if len(trimmed) < 1 || len(trimmed) > 32 {
		return fmt.Errorf("profile name must be 1–32 characters")
	}
	if strings.ContainsAny(trimmed, `/\`) {
		return fmt.Errorf("profile name cannot contain slashes")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for existing := range s.data.Profiles {
		if strings.EqualFold(existing, trimmed) {
			return fmt.Errorf("profile %q already exists", existing)
		}
	}
	s.data.Profiles[trimmed] = make(map[string]ProfileRule)
	return s.saveLocked()
}

// DeleteProfile deletes a non-Default profile, switching active to Default if needed.
func (s *Store) DeleteProfile(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || strings.EqualFold(trimmed, "Default") {
		return fmt.Errorf("cannot delete Default profile")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.data.Profiles[trimmed]; !ok {
		return fmt.Errorf("profile %q not found", trimmed)
	}
	if len(s.data.Profiles) <= 1 {
		return fmt.Errorf("cannot delete the last remaining profile")
	}
	delete(s.data.Profiles, trimmed)
	if s.data.ActiveProfile == trimmed {
		if _, ok := s.data.Profiles["Default"]; ok {
			s.data.ActiveProfile = "Default"
		} else {
			for k := range s.data.Profiles {
				s.data.ActiveProfile = k
				break
			}
		}
	}
	return s.saveLocked()
}

// GetProfileRules returns a deep copy of saved MAC -> ProfileRule entries for profileName.
func (s *Store) GetProfileRules(profileName string) map[string]ProfileRule {
	s.mu.Lock()
	defer s.mu.Unlock()

	if profileName == "" {
		return map[string]ProfileRule{}
	}
	src := s.data.Profiles[profileName]
	out := make(map[string]ProfileRule, len(src))
	for mac, r := range src {
		if r.IsActive() {
			out[mac] = r
		}
	}
	return out
}

// SetProfileRule saves or removes a MAC rule inside profileName.
func (s *Store) SetProfileRule(profileName, mac string, rule ProfileRule) error {
	trimmed := strings.TrimSpace(profileName)
	if trimmed == "" {
		return nil
	}
	key := NormalizeMACKey(mac)

	s.mu.Lock()
	defer s.mu.Unlock()
	prof, ok := s.data.Profiles[trimmed]
	if !ok {
		return fmt.Errorf("profile %q not found", trimmed)
	}
	if !rule.IsActive() {
		delete(prof, key)
	} else {
		prof[key] = rule
	}
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
