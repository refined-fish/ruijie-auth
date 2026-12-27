package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/refined-fish/ruijie-auth/internal/config"
)

func TestEngineAuthenticatesLogsOutAndProtectsSecrets(t *testing.T) {
	const (
		modulus  = "94dd2a8675fb779e6b9f7103698634cd400f27a154afa67af6166a43fc26417222a79506d34cacc7641946abda1785b7acf9910ad6a0978c91ec84d40b71d2891379af19ffb333e7517e390bd26ac312fe940c340466b4a5d4af1d65c3b5944078f96a1a51a5a53e4bc302818b7c9f63c4a1b07bd7d874cef1c3d4b2f5eb7871"
		rawQuery = "wlanuserip=opaque&mac=0123456789abcdef0123456789abcdef&nasip=n"
	)
	var online atomic.Bool
	var logins atomic.Int32
	var logouts atomic.Int32
	var recoverCalls atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/probe1", "/probe2":
			if online.Load() {
				writer.WriteHeader(http.StatusNoContent)
				return
			}
			fmt.Fprintf(writer, `<script>location.href='%s/eportal/index.jsp?%s'</script>`, server.URL, rawQuery)
		case "/eportal/index.jsp":
			fmt.Fprint(writer, `<html><title>Portal</title></html>`)
		case "/eportal/redirectortosuccess.jsp":
			recoverCalls.Add(1)
			http.NotFound(writer, request)
		case "/eportal/InterFace.do":
			switch request.URL.Query().Get("method") {
			case "pageInfo":
				fmt.Fprintf(writer, `{"passwordEncrypt":"true","publicKeyExponent":"10001","publicKeyModulus":%q}`, modulus)
			case "getServices":
				serviceJSON, _ := json.Marshal([]map[string]string{{"serviceName": "example-access", "serviceShowName": "示例接入服务", "serviceDefault": "false"}})
				response, _ := json.Marshal(map[string]string{"serviceJson": string(serviceJSON)})
				writer.Write(response)
			case "login":
				logins.Add(1)
				online.Store(true)
				fmt.Fprint(writer, `{"result":"success","message":"ok","userIndex":"session-token","keepaliveInterval":"0"}`)
			case "getOnlineUserInfo":
				if online.Load() {
					fmt.Fprint(writer, `{"result":"success","message":"ok","keepaliveInterval":"0"}`)
				} else {
					fmt.Fprint(writer, `{"result":"fail","message":"offline"}`)
				}
			case "logout":
				logouts.Add(1)
				online.Store(false)
				fmt.Fprint(writer, `{"result":"success"}`)
			default:
				http.Error(writer, "unknown method", http.StatusNotFound)
			}
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	temporary := t.TempDir()
	statePath := filepath.Join(temporary, "state.json")
	configPath := filepath.Join(temporary, "config.json")
	configData, _ := json.Marshal(map[string]any{
		"schema_version":    1,
		"username":          "student-account",
		"password":          "p@ssw0rd",
		"service":           "示例接入服务",
		"probe_interval":    "10ms",
		"request_timeout":   "1s",
		"failure_threshold": 1,
		"retry_initial":     "20ms",
		"retry_max":         "60ms",
		"state_file":        statePath,
		"probes": []config.Probe{
			{URL: server.URL + "/probe1", Status: http.StatusNoContent},
			{URL: server.URL + "/probe2", Status: http.StatusNoContent},
		},
	})
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	online.Store(true)
	onlineCfg := cfg
	onlineCfg.StateFile = filepath.Join(temporary, "online-state.json")
	onlineEngine := NewEngine(onlineCfg, nil)
	if event := onlineEngine.Services(context.Background()); !event.OK || event.Code != "services_unavailable_online" {
		t.Fatalf("online services lookup should be a successful no-data result: %#v", event)
	}
	if event := ReadStatus(onlineCfg.StateFile); !event.OK || event.State != "online" {
		t.Fatalf("online services lookup corrupted status: %#v", event)
	}
	online.Store(false)
	engine := NewEngine(cfg, nil)
	if event := engine.EnsureOnline(context.Background()); !event.OK || event.Code != "authenticated" {
		t.Fatalf("authentication failed: %#v", event)
	}
	if event := engine.Logout(context.Background()); !event.OK || event.Code != "logged_out" {
		t.Fatalf("logout failed: %#v", event)
	}
	if event := engine.EnsureOnline(context.Background()); !event.OK || event.Code != "authenticated" {
		t.Fatalf("re-authentication failed: %#v", event)
	}
	if logins.Load() != 2 || logouts.Load() != 1 {
		t.Fatalf("unexpected transaction counts: login=%d logout=%d", logins.Load(), logouts.Load())
	}
	if recoverCalls.Load() != 0 {
		t.Fatalf("expected zero recoverSession calls while online or authenticated, got %d", recoverCalls.Load())
	}

	online.Store(true)
	if event := engine.EnsureOnline(context.Background()); !event.OK || recoverCalls.Load() != 0 {
		t.Fatalf("EnsureOnline when online must not probe portal recoverSession: event=%#v recoverCalls=%d", event, recoverCalls.Load())
	}

	stateData, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	stateText := string(stateData)
	for _, secret := range []string{"student-account", "p@ssw0rd", "session-token", rawQuery} {
		if strings.Contains(stateText, secret) {
			t.Fatalf("state file leaked sensitive value %q", secret)
		}
	}
}

func TestDaemonRetriesFastOnTransientPortalMaintenanceWithoutLongCooldown(t *testing.T) {
	const rawQuery = "wlanuserip=opaque&mac=0123456789abcdef0123456789abcdef&nasip=n"
	var portalHealthy atomic.Bool
	var online atomic.Bool
	var pageInfoCalls atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/probe1", "/probe2":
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
				call := pageInfoCalls.Add(1)
				if call == 1 {
					writer.WriteHeader(http.StatusBadGateway)
					return
				}
				if call == 2 {
					fmt.Fprint(writer, `<html>maintenance</html>`)
					return
				}
				portalHealthy.Store(true)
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

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	statePath := filepath.Join(t.TempDir(), "state.json")
	data, _ := json.Marshal(map[string]any{
		"schema_version":    1,
		"username":          "student",
		"password":          "p@ssw0rd",
		"service":           "默认接入服务",
		"probe_interval":    "10ms",
		"failure_threshold": 1,
		"request_timeout":   "1s",
		// Long server-rejection backoff proves transient/maintenance errors ignore it.
		"retry_initial": "5s",
		"retry_max":     "10s",
		"state_file":    statePath,
		"probes": []config.Probe{
			{URL: server.URL + "/probe1", Status: http.StatusNoContent},
			{URL: server.URL + "/probe2", Status: http.StatusNoContent},
		},
	})
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sawUnreachable atomic.Bool
	var sawUnsupported atomic.Bool
	var doneOnce sync.Once
	engine := NewEngine(cfg, func(event Event) {
		switch event.Code {
		case "portal_unreachable":
			sawUnreachable.Store(true)
		case "portal_unsupported":
			sawUnsupported.Store(true)
		case "authenticated":
			if event.OK {
				doneOnce.Do(cancel)
			}
		}
	})

	done := make(chan Event, 1)
	go func() { done <- engine.Run(ctx) }()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		cancel()
		t.Fatal("daemon took too long or stalled on transient portal maintenance")
	}
	if !sawUnreachable.Load() || !sawUnsupported.Load() {
		t.Fatalf("expected both portal_unreachable (%v) and portal_unsupported (%v)", sawUnreachable.Load(), sawUnsupported.Load())
	}
	if !online.Load() || !portalHealthy.Load() {
		t.Fatal("expected daemon to authenticate immediately once portal recovered")
	}
}

func TestDaemonDelaysAndRecoversAfterServerRejectionWithoutHalting(t *testing.T) {
	const rawQuery = "wlanuserip=opaque&mac=0123456789abcdef0123456789abcdef&nasip=n"
	var loginCalls atomic.Int32
	var portalCalls atomic.Int32
	var online atomic.Bool
	var allowLogin atomic.Bool
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/probe1", "/probe2":
			if online.Load() {
				writer.WriteHeader(http.StatusNoContent)
				return
			}
			fmt.Fprintf(writer, `<script>location.href='%s/eportal/index.jsp?%s'</script>`, server.URL, rawQuery)
		case "/eportal/index.jsp":
			fmt.Fprint(writer, `<html></html>`)
		case "/eportal/redirectortosuccess.jsp":
			portalCalls.Add(1)
			http.NotFound(writer, request)
		case "/eportal/InterFace.do":
			portalCalls.Add(1)
			switch request.URL.Query().Get("method") {
			case "pageInfo":
				fmt.Fprint(writer, `{"passwordEncrypt":"false"}`)
			case "getServices":
				fmt.Fprint(writer, `{"serviceJson":"[{\"serviceName\":\"default-access\",\"serviceShowName\":\"默认接入服务\",\"serviceDefault\":\"true\"}]"}`)
			case "login":
				call := loginCalls.Add(1)
				if call <= 2 && !allowLogin.Load() {
					fmt.Fprint(writer, `{"result":"fail","message":"密码错误"}`)
					return
				}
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

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	statePath := filepath.Join(t.TempDir(), "state.json")
	data, _ := json.Marshal(map[string]any{
		"schema_version":    1,
		"username":          "student",
		"password":          "updated-remotely",
		"service":           "默认接入服务",
		"probe_interval":    "5ms",
		"failure_threshold": 1,
		"request_timeout":   "1s",
		"retry_initial":     "50ms",
		"retry_max":         "80ms",
		"state_file":        statePath,
		"probes": []config.Probe{
			{URL: server.URL + "/probe1", Status: http.StatusNoContent},
			{URL: server.URL + "/probe2", Status: http.StatusNoContent},
		},
	})
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	// Verify online daemon makes zero requests to the portal.
	online.Store(true)
	ctxOnline, cancelOnline := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer cancelOnline()
	NewEngine(cfg, nil).Run(ctxOnline)
	if portalCalls.Load() != 0 {
		t.Fatalf("expected 0 portal calls when online, got %d", portalCalls.Load())
	}

	// Verify server rejections use retry_initial..retry_max backoff (not probe_interval spam)
	// and automatically succeed once the remote user resolves the credential issue.
	online.Store(false)
	ctxRetry, cancelRetry := context.WithCancel(context.Background())
	defer cancelRetry()
	var doneOnce sync.Once
	engine := NewEngine(cfg, func(event Event) {
		if event.Code == "credentials_rejected" && loginCalls.Load() == 2 {
			allowLogin.Store(true)
		}
		if event.OK && event.Code == "authenticated" {
			doneOnce.Do(cancelRetry)
		}
	})
	done := make(chan Event, 1)
	go func() { done <- engine.Run(ctxRetry) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancelRetry()
		t.Fatal("daemon stopped retrying or failed to recover after server rejection was resolved")
	}
	if !online.Load() || loginCalls.Load() != 3 {
		t.Fatalf("expected recovery on 3rd attempt after backoff, online=%v loginCalls=%d", online.Load(), loginCalls.Load())
	}
}

func TestPostAuthHookRunsOnlyOnFreshAuthenticationAndPreservesOnlineStateOnError(t *testing.T) {
	const rawQuery = "wlanuserip=opaque&mac=0123456789abcdef0123456789abcdef&nasip=n"
	var online atomic.Bool
	var allowLogin atomic.Bool
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/probe1", "/probe2":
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
				if !allowLogin.Load() {
					fmt.Fprint(writer, `{"result":"fail","message":"密码错误"}`)
					return
				}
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

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	statePath := filepath.Join(t.TempDir(), "state.json")
	data, _ := json.Marshal(map[string]any{
		"schema_version":    1,
		"username":          "student",
		"password":          "secret",
		"service":           "默认接入服务",
		"probe_interval":    "10ms",
		"failure_threshold": 1,
		"request_timeout":   "1s",
		"retry_initial":     "20ms",
		"retry_max":         "40ms",
		"state_file":        statePath,
		"probes": []config.Probe{
			{URL: server.URL + "/probe1", Status: http.StatusNoContent},
			{URL: server.URL + "/probe2", Status: http.StatusNoContent},
		},
	})
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	var hookCalls atomic.Int32
	var hookShouldFail atomic.Bool
	var sawHookFailureEvent atomic.Bool
	engine := NewEngine(cfg, func(event Event) {
		if event.Code == "post_auth_hook_failed" {
			sawHookFailureEvent.Store(true)
		}
	})
	engine.SetPostAuthHook(func(context.Context) error {
		hookCalls.Add(1)
		if hookShouldFail.Load() {
			return errors.New("simulated hook failure")
		}
		return nil
	})

	// 1. Already online: EnsureOnline must NOT trigger post-auth hook.
	online.Store(true)
	if event := engine.EnsureOnline(context.Background()); !event.OK || event.Code != "online" {
		t.Fatalf("expected online event, got %#v", event)
	}
	if hookCalls.Load() != 0 {
		t.Fatalf("expected 0 hook calls when already online, got %d", hookCalls.Load())
	}

	// 2. Authentication fails: must NOT trigger post-auth hook.
	online.Store(false)
	allowLogin.Store(false)
	if event := engine.EnsureOnline(context.Background()); event.OK || event.Code != "credentials_rejected" {
		t.Fatalf("expected credentials_rejected, got %#v", event)
	}
	if hookCalls.Load() != 0 {
		t.Fatalf("expected 0 hook calls when authentication failed, got %d", hookCalls.Load())
	}

	// 3. Fresh authentication succeeds even if hook fails, and state remains online/authenticated.
	allowLogin.Store(true)
	hookShouldFail.Store(true)
	if event := engine.EnsureOnline(context.Background()); !event.OK || event.Code != "authenticated" {
		t.Fatalf("expected authenticated despite hook failure, got %#v", event)
	}
	if hookCalls.Load() != 1 || !sawHookFailureEvent.Load() {
		t.Fatalf("expected 1 hook call and post_auth_hook_failed sink event, calls=%d sawFail=%v", hookCalls.Load(), sawHookFailureEvent.Load())
	}
	if status := ReadStatus(statePath); !status.OK || status.State != "online" || status.Code != "authenticated" {
		t.Fatalf("hook error must not overwrite authenticated state file, got %#v", status)
	}
}
