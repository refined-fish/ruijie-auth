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
	"sync/atomic"
	"testing"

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
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/probe1", "/probe2":
			if online.Load() {
				writer.WriteHeader(http.StatusNoContent)
				return
			}
			fmt.Fprintf(writer, `<script>location.href='%s/eportal/index.jsp?%s'</script>`, server.URL, rawQuery)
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
