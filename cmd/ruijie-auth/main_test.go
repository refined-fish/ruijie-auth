package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/refined-fish/ruijie-auth/internal/app"
)

func TestMain(m *testing.M) {
	if os.Getenv("RUIJIE_AUTH_EVENT") == "authenticated" && os.Getenv("TEST_HOOK_MARKER_FILE") != "" {
		fmt.Println("hook stdout noise must not corrupt core JSON stdout")
		_, _ = fmt.Fprintln(os.Stderr, "hook stderr noise")
		_ = os.WriteFile(os.Getenv("TEST_HOOK_MARKER_FILE"), []byte("authenticated"), 0o600)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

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
	for _, command := range []string{"once", "logout", "validate-config"} {
		t.Run(command, func(t *testing.T) {
			exitCode, event := captureRun(t, []string{command, "--config", configPath})
			if exitCode != 2 || event.Code != "invalid_config" || !strings.Contains(event.Message, "username is required") {
				t.Fatalf("%s unexpectedly accepted a discovery-only config: exit=%d event=%#v", command, exitCode, event)
			}
		})
	}
}

func TestPostAuthHookCLIFlagValidationAndExecution(t *testing.T) {
	const rawQuery = "wlanuserip=opaque&mac=0123456789abcdef0123456789abcdef&nasip=n"
	var online atomic.Bool
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/probe1":
			if online.Load() {
				writer.WriteHeader(http.StatusNoContent)
				return
			}
			fmt.Fprintf(writer, `<script>location.href='%s/eportal/index.jsp?%s'</script>`, server.URL, rawQuery)
		case "/eportal/index.jsp":
			fmt.Fprint(writer, `<html></html>`)
		case "/eportal/InterFace.do":
			switch request.URL.Query().Get("method") {
			case "pageInfo":
				fmt.Fprint(writer, `{"passwordEncrypt":"false"}`)
			case "getServices":
				fmt.Fprint(writer, `{"serviceJson":"[{\"serviceName\":\"default-access\",\"serviceShowName\":\"默认接入服务\",\"serviceDefault\":\"true\"}]"}`)
			case "login":
				online.Store(true)
				fmt.Fprint(writer, `{"result":"success","userIndex":"session-token","keepaliveInterval":"0"}`)
			case "getOnlineUserInfo":
				fmt.Fprint(writer, `{"result":"success","keepaliveInterval":"0"}`)
			default:
				http.NotFound(writer, request)
			}
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	configJSON := `{
  "schema_version": 1,
  "username": "student",
  "password": "secret",
  "service": "默认接入服务",
  "request_timeout": "1s",
  "state_file": "state.json",
  "probes": [{"url": ` + fmtJSON(t, server.URL+"/probe1") + `, "status": 204}]
}`
	if err := os.WriteFile(configPath, []byte(configJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Reject missing executable or directory path with exit code 2.
	if exitCode, event := captureRun(t, []string{"once", "--config", configPath, "--post-auth-hook", filepath.Join(tempDir, "missing-hook")}); exitCode != 2 || event.Code != "invalid_config" {
		t.Fatalf("expected invalid_config for missing hook, got exit=%d event=%#v", exitCode, event)
	}
	if exitCode, event := captureRun(t, []string{"once", "--config", configPath, "--post-auth-hook", tempDir}); exitCode != 2 || event.Code != "invalid_config" {
		t.Fatalf("expected invalid_config for directory hook, got exit=%d event=%#v", exitCode, event)
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(tempDir, "hook.marker")
	t.Setenv("TEST_HOOK_MARKER_FILE", markerPath)

	// Fresh authentication invokes the executable without polluting JSON stdout.
	exitCode, event := captureRun(t, []string{"once", "--config", configPath, "--post-auth-hook", executable})
	if exitCode != 0 || !event.OK || event.Code != "authenticated" {
		t.Fatalf("once with post-auth hook failed: exit=%d event=%#v", exitCode, event)
	}
	if marker, err := os.ReadFile(markerPath); err != nil || string(marker) != "authenticated" {
		t.Fatalf("expected post-auth hook marker file to be written, err=%v content=%q", err, marker)
	}

	// Subsequent once while already online must NOT invoke the hook again.
	if err := os.Remove(markerPath); err != nil {
		t.Fatal(err)
	}
	exitCode, event = captureRun(t, []string{"once", "--config", configPath, "--post-auth-hook", executable})
	if exitCode != 0 || !event.OK || event.Code != "online" {
		t.Fatalf("once while online failed: exit=%d event=%#v", exitCode, event)
	}
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("hook should not run when already online, stat err=%v", err)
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
