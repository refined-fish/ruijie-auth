package app

import (
	"context"
	"encoding/json"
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

func TestEngineAuthenticatesAndSafelyRefreshes(t *testing.T) {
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
		"mode":              "guard",
		"probe_interval":    "10ms",
		"request_timeout":   "1s",
		"refresh_delay":     "1ms",
		"failure_threshold": 2,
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
	if event := engine.Refresh(context.Background()); !event.OK {
		t.Fatalf("refresh failed: %#v", event)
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

func TestDaemonRecoversAfterTransientPortalBootstrapError(t *testing.T) {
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
				if pageInfoCalls.Add(1) == 1 && !portalHealthy.Load() {
					writer.WriteHeader(http.StatusBadGateway)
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
		"mode":              "guard",
		"probe_interval":    "5ms",
		"failure_threshold": 1,
		"request_timeout":   "1s",
		"retry_initial":     "5ms",
		"retry_max":         "20ms",
		"refresh_delay":     "1ms",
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sawUnreachable atomic.Bool
	var doneOnce sync.Once
	engine := NewEngine(cfg, func(event Event) {
		if event.Code == "portal_unreachable" {
			sawUnreachable.Store(true)
		}
		if event.OK && event.Code == "authenticated" {
			doneOnce.Do(cancel)
		}
	})

	done := make(chan Event, 1)
	go func() { done <- engine.Run(ctx) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("daemon did not recover after transient portal 502 error")
	}
	if !sawUnreachable.Load() {
		t.Fatal("expected daemon to report portal_unreachable on 502 bootstrap error")
	}
	if !online.Load() {
		t.Fatal("expected daemon to authenticate on retry once portal recovered")
	}
}

func TestDaemonCircuitsOnRejectedCredentialsAndHasZeroOnlinePortalHits(t *testing.T) {
	const rawQuery = "wlanuserip=opaque&mac=0123456789abcdef0123456789abcdef&nasip=n"
	var loginCalls atomic.Int32
	var portalCalls atomic.Int32
	var online atomic.Bool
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
				loginCalls.Add(1)
				fmt.Fprint(writer, `{"result":"fail","message":"密码错误"}`)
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
		"password":          "wrong",
		"service":           "默认接入服务",
		"mode":              "guard",
		"refresh_at":        []string{"04:15"},
		"probe_interval":    "5ms",
		"failure_threshold": 1,
		"request_timeout":   "1s",
		"retry_initial":     "5ms",
		"retry_max":         "10ms",
		"refresh_delay":     "1ms",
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

	// Verify online daemon makes zero requests to the portal even with refresh_at set in guard mode.
	online.Store(true)
	ctxOnline, cancelOnline := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancelOnline()
	NewEngine(cfg, nil).Run(ctxOnline)
	if portalCalls.Load() != 0 {
		t.Fatalf("expected 0 portal calls when online in guard mode, got %d", portalCalls.Load())
	}
	if status := ReadStatus(statePath); status.NextActionAt != "" {
		t.Fatalf("guard mode should not emit scheduled next_action_at, got %q", status.NextActionAt)
	}

	// Verify rejected credentials trip circuit breaker and never retry login.
	online.Store(false)
	ctxBad, cancelBad := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancelBad()
	NewEngine(cfg, nil).Run(ctxBad)
	if loginCalls.Load() != 1 {
		t.Fatalf("expected circuit breaker to halt after 1 login attempt on credentials_rejected, got %d", loginCalls.Load())
	}
}
