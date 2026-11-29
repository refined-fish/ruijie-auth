package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRuntimeUsesSimplifiedGuardDefaults(t *testing.T) {
	cfg := Defaults()
	cfg.Username = "user"
	cfg.Password = "secret"
	cfg.Service = "示例接入服务"
	runtime, err := cfg.runtime("config.json", true)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.ProbeEvery != 5*time.Second || runtime.FailureThreshold != 1 || runtime.Timeout != 5*time.Second {
		t.Fatalf("unexpected default timing: probe_interval=%s failure_threshold=%d timeout=%s", runtime.ProbeEvery, runtime.FailureThreshold, runtime.Timeout)
	}
	if runtime.RetryFirst != time.Minute || runtime.RetryLimit != 3*time.Minute {
		t.Fatalf("unexpected retry backoff defaults: initial=%s max=%s", runtime.RetryFirst, runtime.RetryLimit)
	}
	if len(runtime.Probes) != 4 || runtime.Probes[0].URL != "http://connectivitycheck.platform.hicloud.com/generate_204" {
		t.Fatalf("unexpected default probes: %#v", runtime.Probes)
	}
}

func TestLoadRejectsRemovedConfigurationFields(t *testing.T) {
	for _, field := range []string{
		`"password_mode": "auto"`,
		`"mode": "guard"`,
		`"refresh_at": ["04:15"]`,
		`"refresh_delay": "3s"`,
		`"portal_hint": "http://portal.example.invalid"`,
		`"trusted_portal_hosts": ["portal.example.invalid"]`,
		`"kick_other_sessions": false`,
		`"allow_unverified_scheduled_refresh": false`,
	} {
		t.Run(field, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			content := `{"schema_version":1,"username":"u","password":"p","service":"s",` + field + `}`
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("expected removed field %s to be rejected as unknown", field)
			}
		})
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

func TestDiscoveryRuntimeDoesNotRequireCredentialsOrDaemonSettings(t *testing.T) {
	cfg := Defaults()
	cfg.Username = ""
	cfg.Password = ""
	cfg.Service = ""
	// These settings are not used by discover or services and must not prevent
	// a first-run service lookup before the user has configured the daemon.
	cfg.ProbeInterval = "not-a-duration"
	cfg.FailureThreshold = 0
	cfg.RetryInitial = "not-a-duration"
	cfg.RetryMax = "not-a-duration"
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
		{"retry order", func(cfg *File) { cfg.RetryInitial = "5m"; cfg.RetryMax = "1m" }, "retry_initial cannot exceed retry_max"},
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
