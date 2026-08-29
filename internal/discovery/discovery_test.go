package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/refined-fish/ruijie-auth/internal/config"
)

func TestCheckRequiresTwoMatchingOnlineProbes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/one" || request.URL.Path == "/two" {
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		writer.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	discoverer := New([]config.Probe{
		{URL: server.URL + "/one", Status: http.StatusNoContent},
		{URL: server.URL + "/two", Status: http.StatusNoContent},
		{URL: server.URL + "/three", Status: http.StatusNoContent},
	}, time.Second)
	outcome := discoverer.Check(context.Background())
	if outcome.Status != Online || outcome.OnlineMatches != 2 {
		t.Fatalf("unexpected outcome: %#v", outcome)
	}
}

func TestCheckExtractsJavaScriptPortalLanding(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fmt.Fprint(writer, `<script>top.self.location.href='http://192.0.2.10/eportal/index.jsp?wlanuserip=x&mac=y'</script>`)
	}))
	defer server.Close()
	discoverer := New([]config.Probe{{URL: server.URL, Status: http.StatusNoContent}}, time.Second)
	outcome := discoverer.Check(context.Background())
	if outcome.Status != CaptivePortal || outcome.Landing == nil {
		t.Fatalf("portal was not discovered: %#v", outcome)
	}
	if outcome.Landing.Hostname() != "192.0.2.10" {
		t.Fatalf("unexpected portal host: %s", outcome.Landing.Hostname())
	}
}
