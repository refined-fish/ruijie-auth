package discovery

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestCheckReturnsEarlyWhenEnoughProbesMatchOnline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/slow" {
			select {
			case <-request.Context().Done():
			case <-time.After(2 * time.Second):
			}
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	discoverer := New([]config.Probe{
		{URL: server.URL + "/fast1", Status: http.StatusNoContent},
		{URL: server.URL + "/fast2", Status: http.StatusNoContent},
		{URL: server.URL + "/slow", Status: http.StatusNoContent},
	}, 2*time.Second)

	started := time.Now()
	outcome := discoverer.Check(context.Background())
	elapsed := time.Since(started)
	if outcome.Status != Online || outcome.OnlineMatches != 2 {
		t.Fatalf("unexpected outcome: %#v", outcome)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("Check waited for slow probe instead of returning early: elapsed=%s", elapsed)
	}
}

func TestCheckExtractsJavaScriptPortalLandingAndIgnoresBodyLinks(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/probe":
			fmt.Fprintf(writer, `<script>top.self.location.href='%s/eportal/index.jsp?wlanuserip=x&mac=y'</script>`, server.URL)
		case "/eportal/index.jsp":
			fmt.Fprint(writer, `<html><body><a href="http://self.example.test/help">help</a></body></html>`)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	discoverer := New([]config.Probe{{URL: server.URL + "/probe", Status: http.StatusNoContent}}, time.Second)
	outcome := discoverer.Check(context.Background())
	if outcome.Status != CaptivePortal || outcome.Landing == nil {
		t.Fatalf("portal was not discovered: %#v", outcome)
	}
	want := server.URL + "/eportal/index.jsp?wlanuserip=x&mac=y"
	if outcome.Landing.String() != want {
		t.Fatalf("want landing %q, got %q", want, outcome.Landing.String())
	}
}

func TestCheckFollowsPortalHTTPToHTTPSUpgrade(t *testing.T) {
	const rawQuery = "wlanuserip=1&mac=aa&nasip=n"
	httpsPortal := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/eportal/index.jsp" {
			fmt.Fprint(writer, `<html><title>Portal</title></html>`)
			return
		}
		http.NotFound(writer, request)
	}))
	defer httpsPortal.Close()

	var httpServer *httptest.Server
	httpServer = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/probe":
			http.Redirect(writer, request, httpServer.URL+"/eportal/index.jsp?"+rawQuery, http.StatusFound)
		case "/eportal/index.jsp":
			target := httpsPortal.URL + "/eportal/index.jsp"
			if request.URL.RawQuery != "" {
				target += "?" + request.URL.RawQuery
			}
			http.Redirect(writer, request, target, http.StatusFound)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer httpServer.Close()

	discoverer := New([]config.Probe{{URL: httpServer.URL + "/probe", Status: http.StatusNoContent}}, 2*time.Second)
	discoverer.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	outcome := discoverer.Check(context.Background())
	if outcome.Status != CaptivePortal || outcome.Landing == nil {
		t.Fatalf("expected upgraded HTTPS captive portal, got %#v", outcome)
	}
	if !strings.HasPrefix(outcome.Landing.String(), httpsPortal.URL+"/eportal/index.jsp?"+rawQuery) {
		t.Fatalf("expected HTTPS portal landing with query, got %q", outcome.Landing.String())
	}
}
