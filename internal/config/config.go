package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const SchemaVersion = 1

type Probe struct {
	URL          string `json:"url"`
	Status       int    `json:"status"`
	BodyEquals   string `json:"body_equals,omitempty"`
	BodyContains string `json:"body_contains,omitempty"`
}

type File struct {
	SchemaVersion                   int      `json:"schema_version"`
	Username                        string   `json:"username"`
	Password                        string   `json:"password"`
	PasswordMode                    string   `json:"password_mode,omitempty"`
	Service                         string   `json:"service"`
	Mode                            string   `json:"mode"`
	RefreshAt                       []string `json:"refresh_at,omitempty"`
	ProbeInterval                   string   `json:"probe_interval,omitempty"`
	FailureThreshold                int      `json:"failure_threshold,omitempty"`
	RequestTimeout                  string   `json:"request_timeout,omitempty"`
	RetryInitial                    string   `json:"retry_initial,omitempty"`
	RetryMax                        string   `json:"retry_max,omitempty"`
	RefreshDelay                    string   `json:"refresh_delay,omitempty"`
	StateFile                       string   `json:"state_file,omitempty"`
	PortalHint                      string   `json:"portal_hint,omitempty"`
	TrustedPortalHosts              []string `json:"trusted_portal_hosts,omitempty"`
	KickOtherSessions               bool     `json:"kick_other_sessions,omitempty"`
	AllowUnverifiedScheduledRefresh bool     `json:"allow_unverified_scheduled_refresh,omitempty"`
	Probes                          []Probe  `json:"probes,omitempty"`
}

type Runtime struct {
	File
	ConfigPath       string
	ProbeEvery       time.Duration
	Timeout          time.Duration
	RetryFirst       time.Duration
	RetryLimit       time.Duration
	RefreshWait      time.Duration
	RefreshClockMins []int
}

func Defaults() File {
	return File{
		SchemaVersion:    SchemaVersion,
		Mode:             "guard",
		PasswordMode:     "auto",
		ProbeInterval:    "30s",
		FailureThreshold: 2,
		RequestTimeout:   "8s",
		RetryInitial:     "5s",
		RetryMax:         "5m",
		RefreshDelay:     "3s",
		StateFile:        "ruijie-auth-state.json",
		Probes: []Probe{
			{URL: "http://connectivitycheck.platform.hicloud.com/generate_204", Status: 204},
			{URL: "http://wifi.vivo.com.cn/generate_204", Status: 204},
			{URL: "http://captive.apple.com/hotspot-detect.html", Status: 200, BodyContains: "Success"},
			{URL: "http://www.msftconnecttest.com/connecttest.txt", Status: 200, BodyEquals: "Microsoft Connect Test"},
		},
	}
}

func Load(path string) (Runtime, error) {
	return load(path, true)
}

// LoadForDiscovery loads the subset of the configuration used by the
// credential-free discover and services commands. Authentication credentials
// and daemon-only settings are deliberately not required or interpreted.
func LoadForDiscovery(path string) (Runtime, error) {
	return load(path, false)
}

func load(path string, requireFullConfig bool) (Runtime, error) {
	var r io.Reader
	var permissions os.FileMode
	if path == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return Runtime{}, fmt.Errorf("open config: %w", err)
		}
		defer f.Close()
		if runtime.GOOS != "windows" {
			info, err := f.Stat()
			if err != nil {
				return Runtime{}, fmt.Errorf("inspect config permissions: %w", err)
			}
			permissions = info.Mode().Perm()
		}
		r = f
	}

	cfg := Defaults()
	dec := json.NewDecoder(io.LimitReader(r, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Runtime{}, fmt.Errorf("decode config: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return Runtime{}, err
	}
	if permissions&0o077 != 0 && (requireFullConfig || cfg.Username != "" || cfg.Password != "") {
		return Runtime{}, errors.New("config contains credentials and must not be readable by group or others; use chmod 600")
	}

	runtime, err := cfg.runtime(path, requireFullConfig)
	if err != nil {
		return Runtime{}, err
	}
	return runtime, nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err == io.EOF {
		return nil
	} else if err != nil {
		return fmt.Errorf("decode trailing config data: %w", err)
	}
	return errors.New("config contains multiple JSON values")
}

func (f File) runtime(path string, requireFullConfig bool) (Runtime, error) {
	if f.SchemaVersion != SchemaVersion {
		return Runtime{}, fmt.Errorf("unsupported schema_version %d", f.SchemaVersion)
	}
	f.Username = strings.TrimSpace(f.Username)
	f.Service = strings.TrimSpace(f.Service)
	f.Mode = strings.ToLower(strings.TrimSpace(f.Mode))
	f.PasswordMode = strings.ToLower(strings.TrimSpace(f.PasswordMode))
	if len(f.Probes) < 1 {
		return Runtime{}, errors.New("at least one connectivity probe is required")
	}
	for i, p := range f.Probes {
		probeURL, err := url.Parse(strings.TrimSpace(p.URL))
		if err != nil || probeURL.Scheme != "http" || probeURL.Hostname() == "" || probeURL.User != nil {
			return Runtime{}, fmt.Errorf("probes[%d].url must use plain HTTP so captive redirects remain observable", i)
		}
		f.Probes[i].URL = probeURL.String()
		if p.Status < 100 || p.Status > 599 {
			return Runtime{}, fmt.Errorf("probes[%d].status is invalid", i)
		}
	}

	timeout, err := positiveDuration("request_timeout", f.RequestTimeout)
	if err != nil {
		return Runtime{}, err
	}

	f.TrustedPortalHosts = normalizeHosts(f.TrustedPortalHosts)
	f.StateFile = strings.TrimSpace(f.StateFile)
	if strings.ContainsRune(f.StateFile, '\x00') {
		return Runtime{}, errors.New("state_file contains an invalid null character")
	}
	if f.StateFile == "" {
		f.StateFile = "ruijie-auth-state.json"
	}
	f.PortalHint = strings.TrimSpace(f.PortalHint)
	if f.PortalHint != "" {
		hint, err := url.Parse(f.PortalHint)
		if err != nil || hint.Hostname() == "" || hint.User != nil || (hint.Scheme != "http" && hint.Scheme != "https") {
			return Runtime{}, errors.New("portal_hint must be an absolute HTTP or HTTPS URL")
		}
	}
	for _, host := range f.TrustedPortalHosts {
		parsed, err := url.Parse("http://" + host)
		if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return Runtime{}, fmt.Errorf("trusted_portal_hosts entry %q must be a hostname or host:port", host)
		}
	}
	if path != "-" && !filepath.IsAbs(f.StateFile) {
		f.StateFile = filepath.Join(filepath.Dir(path), f.StateFile)
	}
	if !requireFullConfig {
		return Runtime{
			File:       f,
			ConfigPath: path,
			Timeout:    timeout,
		}, nil
	}

	if f.Username == "" {
		return Runtime{}, errors.New("username is required")
	}
	if f.Password == "" {
		return Runtime{}, errors.New("password is required")
	}
	if f.Service == "" {
		return Runtime{}, errors.New("service is required")
	}
	switch f.Mode {
	case "guard", "scheduled", "guard_and_scheduled":
	default:
		return Runtime{}, errors.New("mode must be guard, scheduled, or guard_and_scheduled")
	}
	switch f.PasswordMode {
	case "auto", "encrypted", "plaintext":
	default:
		return Runtime{}, errors.New("password_mode must be auto, encrypted, or plaintext")
	}
	if f.FailureThreshold < 1 || f.FailureThreshold > 20 {
		return Runtime{}, errors.New("failure_threshold must be between 1 and 20")
	}
	probeEvery, err := positiveDuration("probe_interval", f.ProbeInterval)
	if err != nil {
		return Runtime{}, err
	}
	retryFirst, err := positiveDuration("retry_initial", f.RetryInitial)
	if err != nil {
		return Runtime{}, err
	}
	retryLimit, err := positiveDuration("retry_max", f.RetryMax)
	if err != nil {
		return Runtime{}, err
	}
	refreshWait, err := positiveDuration("refresh_delay", f.RefreshDelay)
	if err != nil {
		return Runtime{}, err
	}
	if retryFirst > retryLimit {
		return Runtime{}, errors.New("retry_initial cannot exceed retry_max")
	}
	clockMins, err := parseRefreshTimes(f.RefreshAt)
	if err != nil {
		return Runtime{}, err
	}
	if (f.Mode == "scheduled" || f.Mode == "guard_and_scheduled") && len(clockMins) == 0 {
		return Runtime{}, errors.New("refresh_at is required for a scheduled mode")
	}

	return Runtime{
		File:             f,
		ConfigPath:       path,
		ProbeEvery:       probeEvery,
		Timeout:          timeout,
		RetryFirst:       retryFirst,
		RetryLimit:       retryLimit,
		RefreshWait:      refreshWait,
		RefreshClockMins: clockMins,
	}, nil
}

func positiveDuration(name, raw string) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive Go duration", name)
	}
	return d, nil
}

func parseRefreshTimes(values []string) ([]int, error) {
	seen := map[int]bool{}
	for _, raw := range values {
		parts := strings.Split(strings.TrimSpace(raw), ":")
		if len(parts) != 2 {
			return nil, fmt.Errorf("refresh_at value %q must use HH:MM", raw)
		}
		t, err := time.Parse("15:04", strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid refresh_at value %q", raw)
		}
		seen[t.Hour()*60+t.Minute()] = true
	}
	result := make([]int, 0, len(seen))
	for minute := range seen {
		result = append(result, minute)
	}
	sort.Ints(result)
	return result, nil
}

func normalizeHosts(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}
