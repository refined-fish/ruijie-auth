package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/refined-fish/ruijie-auth/internal/app"
)

func TestTopLevelHelpDoesNotLoadConfig(t *testing.T) {
	code, event := captureRun(t, []string{"--help"})
	if code != 0 || !event.OK || event.Code != "help" {
		t.Fatalf("unexpected help result: code=%d event=%#v", code, event)
	}
}

func TestSubcommandHelpDoesNotLoadConfig(t *testing.T) {
	code, event := captureRun(t, []string{"once", "--help"})
	if code != 0 || !event.OK || event.Code != "help" {
		t.Fatalf("unexpected subcommand help result: code=%d event=%#v", code, event)
	}
}

func TestUnknownCommandDoesNotFallThroughToConfigLoading(t *testing.T) {
	code, event := captureRun(t, []string{"not-a-command"})
	if code != 2 || event.Code != "invalid_config" || !strings.Contains(event.Message, "unknown command") {
		t.Fatalf("unexpected unknown-command result: code=%d event=%#v", code, event)
	}
}

func TestDiscoveryCommandsRunWithoutCredentials(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	configPath := filepath.Join(t.TempDir(), "discovery.json")
	configJSON := `{
  "schema_version": 1,
  "request_timeout": "1s",
  "state_file": "state.json",
  "probes": [{"url": ` + fmtJSON(t, server.URL) + `, "status": 204}]
}`
	if err := os.WriteFile(configPath, []byte(configJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		command string
		code    string
	}{
		{"discover", "online"},
		{"services", "services_unavailable_online"},
	} {
		t.Run(test.command, func(t *testing.T) {
			exitCode, event := captureRun(t, []string{test.command, "--config", configPath})
			if exitCode != 0 || !event.OK || event.Code != test.code {
				t.Fatalf("credential-free command failed: exit=%d event=%#v", exitCode, event)
			}
		})
	}
}

func TestMutatingCommandsKeepFullConfigValidation(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "discovery-only.json")
	if err := os.WriteFile(configPath, []byte(`{"schema_version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"once", "refresh", "logout", "validate-config"} {
		t.Run(command, func(t *testing.T) {
			exitCode, event := captureRun(t, []string{command, "--config", configPath})
			if exitCode != 2 || event.Code != "invalid_config" || !strings.Contains(event.Message, "username is required") {
				t.Fatalf("%s unexpectedly accepted a discovery-only config: exit=%d event=%#v", command, exitCode, event)
			}
		})
	}
}

func fmtJSON(t *testing.T, value string) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func captureRun(t *testing.T, args []string) (int, app.Event) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	os.Stdout = writer
	code := run(args)
	os.Stdout = original
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	var event app.Event
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatalf("decode output %q: %v", data, err)
	}
	return code, event
}
