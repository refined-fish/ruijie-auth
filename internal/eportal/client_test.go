package eportal

import (
	"net/url"
	"testing"
)

func TestParseLandingPreservesOpaqueQuery(t *testing.T) {
	landing, _ := url.Parse("http://192.0.2.10/eportal/index.jsp?wlanuserip=opaque%2Fvalue&mac=abc123&nasip=n")
	portal, err := ParseLanding(landing)
	if err != nil {
		t.Fatal(err)
	}
	if portal.RawQuery != "wlanuserip=opaque%2Fvalue&mac=abc123&nasip=n" {
		t.Fatalf("raw query changed: %q", portal.RawQuery)
	}
	if portal.MAC != "abc123" {
		t.Fatalf("unexpected mac: %q", portal.MAC)
	}
	if endpoint := portal.Endpoint("InterFace.do?method=login"); endpoint != "http://192.0.2.10/eportal/InterFace.do?method=login" {
		t.Fatalf("unexpected endpoint: %s", endpoint)
	}
}

func TestResolveServiceUsesExactLiveNameOrDisplayName(t *testing.T) {
	services := []Service{
		{Name: "default-access", DisplayName: "默认接入服务", Default: true},
		{Name: "example-access", DisplayName: "示例接入服务"},
	}
	for _, requested := range []string{"example-access", "示例接入服务"} {
		service, err := ResolveService(requested, services)
		if err != nil {
			t.Fatalf("ResolveService(%q): %v", requested, err)
		}
		if service.Name != "example-access" {
			t.Fatalf("ResolveService(%q) selected %q", requested, service.Name)
		}
	}
	if _, err := ResolveService("example", services); err == nil {
		t.Fatal("fuzzy service match should fail closed")
	}
}

func TestParseAuthResultDoesNotExposeAccount(t *testing.T) {
	result, err := parseAuthResult([]byte(`{"result":"fail","message":"账号 student-123 密码错误"}`), "student-123")
	if err != nil {
		t.Fatal(err)
	}
	if result.Code != "credentials_rejected" || !result.Retryable || !result.InteractionRequired {
		t.Fatalf("unexpected result metadata: %#v", result)
	}
	if result.Message != "账号 <account> 密码错误" {
		t.Fatalf("account was not redacted: %q", result.Message)
	}
}
