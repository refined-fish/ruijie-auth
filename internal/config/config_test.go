package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRuntimeParsesScheduledModes(t *testing.T) {
	cfg := Defaults()
	cfg.Username = "user"
	cfg.Password = "secret"
	cfg.Service = "示例接入服务"
	cfg.Mode = "guard_and_scheduled"
	cfg.RefreshAt = []string{"04:00", "01:30", "04:00"}
	runtime, err := cfg.runtime("config.json", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(runtime.RefreshClockMins) != 2 || runtime.RefreshClockMins[0] != 90 || runtime.RefreshClockMins[1] != 240 {
		t.Fatalf("unexpected refresh schedule: %#v", runtime.RefreshClockMins)
	}
	if runtime.ProbeEvery != 30*time.Second || runtime.FailureThreshold != 2 {
		t.Fatalf("unexpected default timing: probe_interval=%s failure_threshold=%d", runtime.ProbeEvery, runtime.FailureThreshold)
	}
	if len(runtime.Probes) != 4 || runtime.Probes[0].URL != "http://connectivitycheck.platform.hicloud.com/generate_204" {
		t.Fatalf("unexpected default probes: %#v", runtime.Probes)
	}
}

func TestRuntimeRejectsHTTPSProbe(t *testing.T) {
	cfg := Defaults()
	cfg.Username = "user"
	cfg.Password = "secret"
	cfg.Service = "internet"
	cfg.Probes = []Probe{{URL: "https://example.com/", Status: 204}}
	if _, err := cfg.runtime("config.json", true); err == nil {
		t.Fatal("HTTPS captive probe should be rejected")
	}
}

func TestRuntimeRejectsUnknownPasswordMode(t *testing.T) {
	cfg := Defaults()
	cfg.Username = "user"
	cfg.Password = "secret"
	cfg.Service = "internet"
	cfg.PasswordMode = "fallback-silently"
	if _, err := cfg.runtime("config.json", true); err == nil {
		t.Fatal("unknown password mode should be rejected")
	}
}

func TestDiscoveryRuntimeDoesNotRequireCredentialsOrDaemonSettings(t *testing.T) {
	cfg := Defaults()
	cfg.Username = ""
	cfg.Password = ""
	cfg.Service = ""
	// These settings are not used by discover or services and must not prevent
	// a first-run service lookup before the user has configured the daemon.
	cfg.Mode = "not-a-daemon-mode"
	cfg.PasswordMode = "not-an-auth-mode"
	cfg.ProbeInterval = "not-a-duration"
	cfg.FailureThreshold = 0
	cfg.RetryInitial = "not-a-duration"
	cfg.RetryMax = "not-a-duration"
	cfg.RefreshDelay = "not-a-duration"
	cfg.RefreshAt = []string{"not-a-time"}
	cfg.RequestTimeout = "2s"
	cfg.StateFile = "state.json"

	runtime, err := cfg.runtime(filepath.Join("config", "config.json"), false)
	if err != nil {
		t.Fatalf("credential-free discovery config was rejected: %v", err)
	}
	if runtime.Timeout != 2*time.Second {
		t.Fatalf("request timeout was not parsed: %s", runtime.Timeout)
	}
	if runtime.StateFile != filepath.Join("config", "state.json") {
		t.Fatalf("state path was not resolved relative to the config: %q", runtime.StateFile)
	}
}

func TestDiscoveryRuntimeStillValidatesUsedSettings(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*File)
		want   string
	}{
		{"schema", func(cfg *File) { cfg.SchemaVersion = 99 }, "schema_version"},
		{"missing probes", func(cfg *File) { cfg.Probes = nil }, "connectivity probe"},
		{"relative probe", func(cfg *File) { cfg.Probes[0].URL = "connectivity-check" }, "plain HTTP"},
		{"HTTPS probe", func(cfg *File) { cfg.Probes[0].URL = "https://example.com/" }, "plain HTTP"},
		{"invalid probe status", func(cfg *File) { cfg.Probes[0].Status = 700 }, "status"},
		{"invalid timeout", func(cfg *File) { cfg.RequestTimeout = "eventually" }, "request_timeout"},
		{"invalid state path", func(cfg *File) { cfg.StateFile = "state\x00.json" }, "state_file"},
		{"invalid portal hint", func(cfg *File) { cfg.PortalHint = "portal.local/eportal" }, "portal_hint"},
		{"portal credentials", func(cfg *File) { cfg.PortalHint = "http://user@portal.local/eportal" }, "portal_hint"},
		{"invalid trusted host", func(cfg *File) { cfg.TrustedPortalHosts = []string{"bad host"} }, "trusted_portal_hosts"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Defaults()
			test.mutate(&cfg)
			_, err := cfg.runtime("config.json", false)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("want an error containing %q, got %v", test.want, err)
			}
		})
	}
}

func TestFullRuntimeStillRequiresEveryAuthenticationField(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*File)
		want   string
	}{
		{"username", func(cfg *File) { cfg.Username = "" }, "username is required"},
		{"password", func(cfg *File) { cfg.Password = "" }, "password is required"},
		{"service", func(cfg *File) { cfg.Service = "" }, "service is required"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Username = "user"
			cfg.Password = "secret"
			cfg.Service = "internet"
			test.mutate(&cfg)
			_, err := cfg.runtime("config.json", true)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("want %q, got %v", test.want, err)
			}
		})
	}
}
