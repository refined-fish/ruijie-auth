package eportal

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestClientBootstrapAndLoginWireFormat(t *testing.T) {
	const (
		exponent = "10001"
		modulus  = "94dd2a8675fb779e6b9f7103698634cd400f27a154afa67af6166a43fc26417222a79506d34cacc7641946abda1785b7acf9910ad6a0978c91ec84d40b71d2891379af19ffb333e7517e390bd26ac312fe940c340466b4a5d4af1d65c3b5944078f96a1a51a5a53e4bc302818b7c9f63c4a1b07bd7d874cef1c3d4b2f5eb7871"
		cipher   = "4c3df9e01f1f5a870564c12706c930ec09a9cdaf43c6f89282831718fadece15d50267cb42f64054585fc68f973826d30bf9061f8c497d07afdc8bc1ce2d9f2c7b897750802e75d5b06119435ba03b6263a01cff42bb5cd866e492bcf3343c4bb8cfad2d16f22d6af68e5b97ec0900b3ad9b6ac2c71da81f2ecbdb232b803ad9"
		rawQuery = "wlanuserip=opaque&mac=0123456789abcdef0123456789abcdef&nasip=n"
	)

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		bodyBytes, _ := io.ReadAll(request.Body)
		body := string(bodyBytes)
		switch request.URL.Query().Get("method") {
		case "pageInfo":
			if body != "queryString="+encodeTwice(rawQuery) {
				t.Errorf("unexpected pageInfo body: %q", body)
			}
			fmt.Fprintf(writer, `{"passwordEncrypt":"true","publicKeyExponent":%q,"publicKeyModulus":%q}`, exponent, modulus)
		case "getServices":
			if request.URL.Query().Get("queryString") != encodeURIComponent(rawQuery) {
				t.Errorf("unexpected getServices decoded query: %q", request.URL.Query().Get("queryString"))
			}
			serviceJSON, _ := json.Marshal([]map[string]string{{"serviceName": "example-access", "serviceShowName": "示例接入服务", "serviceDefault": "false"}})
			response, _ := json.Marshal(map[string]string{"serviceJson": string(serviceJSON)})
			writer.Write(response)
		case "login":
			expected := strings.Join([]string{
				"userId=student",
				"password=" + cipher,
				"service=" + encodeTwice("example-access"),
				"queryString=" + encodeTwice(rawQuery),
				"operatorPwd=",
				"operatorUserId=",
				"validcode=",
				"passwordEncrypt=true",
			}, "&")
			if body != expected {
				t.Errorf("unexpected login body\nwant: %s\n got: %s", expected, body)
			}
			fmt.Fprint(writer, `{"result":"success","message":"ok","userIndex":"session-token","keepaliveInterval":"0"}`)
		default:
			http.Error(writer, "unknown method", http.StatusNotFound)
		}
	}))
	defer server.Close()

	landing, _ := url.Parse(server.URL + "/eportal/index.jsp?" + rawQuery)
	portal, err := ParseLanding(landing)
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(2*time.Second, nil)
	bootstrap, err := client.Bootstrap(context.Background(), portal)
	if err != nil {
		t.Fatal(err)
	}
	service, err := ResolveService("示例接入服务", bootstrap.Services)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Login(context.Background(), bootstrap, "student", "p@ssw0rd", "auto", service)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success || result.UserIndex == "" {
		t.Fatalf("unexpected auth result: %#v", result)
	}
}

func TestClientExplicitPlaintextMode(t *testing.T) {
	const rawQuery = "wlanuserip=opaque&mac=0123456789abcdef0123456789abcdef&nasip=n"
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		bodyBytes, _ := io.ReadAll(request.Body)
		body := string(bodyBytes)
		switch request.URL.Query().Get("method") {
		case "pageInfo":
			fmt.Fprintf(writer, `{"passwordEncrypt":"true","publicKeyExponent":"10001","publicKeyModulus":%q}`, strings.Repeat("a", 128))
		case "getServices":
			serviceJSON, _ := json.Marshal([]map[string]string{{"serviceName": "default-access", "serviceShowName": "默认接入服务", "serviceDefault": "true"}})
			response, _ := json.Marshal(map[string]string{"serviceJson": string(serviceJSON)})
			writer.Write(response)
		case "login":
			if !strings.Contains(body, "password="+encodeTwice("plain pass+%")+"&") {
				t.Errorf("plaintext password was not double encoded: %q", body)
			}
			if !strings.HasSuffix(body, "passwordEncrypt=false") {
				t.Errorf("plaintext mode did not disable passwordEncrypt: %q", body)
			}
			fmt.Fprint(writer, `{"result":"success","userIndex":"token"}`)
		default:
			http.Error(writer, "unknown method", http.StatusNotFound)
		}
	}))
	defer server.Close()

	landing, _ := url.Parse(server.URL + "/eportal/index.jsp?" + rawQuery)
	portal, _ := ParseLanding(landing)
	client := NewClient(time.Second, nil)
	bootstrap, err := client.Bootstrap(context.Background(), portal)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Login(context.Background(), bootstrap, "student", "plain pass+%", "plaintext", bootstrap.Services[0])
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestClientFollowsSameHostRedirectPreservesPostAndDefaultsMAC(t *testing.T) {
	const (
		exponent = "10001"
		modulus  = "94dd2a8675fb779e6b9f7103698634cd400f27a154afa67af6166a43fc26417222a79506d34cacc7641946abda1785b7acf9910ad6a0978c91ec84d40b71d2891379af19ffb333e7517e390bd26ac312fe940c340466b4a5d4af1d65c3b5944078f96a1a51a5a53e4bc302818b7c9f63c4a1b07bd7d874cef1c3d4b2f5eb7871"
		rawQuery = "wlanuserip=opaque&nasip=n"
	)

	var httpsPortal *httptest.Server
	httpsPortal = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		bodyBytes, _ := io.ReadAll(request.Body)
		body := string(bodyBytes)
		switch request.URL.Query().Get("method") {
		case "pageInfo":
			if body != "queryString="+encodeTwice(rawQuery) {
				t.Errorf("redirect dropped pageInfo body: %q", body)
			}
			fmt.Fprintf(writer, `{"passwordEncrypt":"true","publicKeyExponent":%q,"publicKeyModulus":%q}`, exponent, modulus)
		case "getServices":
			serviceJSON, _ := json.Marshal([]map[string]string{{"serviceName": "default-access", "serviceShowName": "默认接入服务", "serviceDefault": "true"}})
			response, _ := json.Marshal(map[string]string{"serviceJson": string(serviceJSON)})
			writer.Write(response)
		case "login":
			wantCipher, err := rsaEncryptString("p@ssw0rd>111111111", modulus, exponent)
			if err != nil {
				t.Fatalf("encrypt helper failed: %v", err)
			}
			if !strings.Contains(body, "password="+wantCipher+"&") {
				t.Errorf("login did not default missing mac to 111111111: %q", body)
			}
			fmt.Fprint(writer, `{"result":"success","userIndex":"token"}`)
		default:
			http.Error(writer, "unknown method", http.StatusNotFound)
		}
	}))
	defer httpsPortal.Close()

	httpRedirector := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		target := httpsPortal.URL + request.URL.RequestURI()
		http.Redirect(writer, request, target, http.StatusTemporaryRedirect)
	}))
	defer httpRedirector.Close()

	landing, _ := url.Parse(httpRedirector.URL + "/eportal/index.jsp?" + rawQuery)
	portal, err := ParseLanding(landing)
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(2*time.Second, nil)
	client.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	bootstrap, err := client.Bootstrap(context.Background(), portal)
	if err != nil {
		t.Fatalf("bootstrap through same-host redirect failed: %v", err)
	}
	if !strings.HasPrefix(portal.BaseURL.String(), httpsPortal.URL) {
		t.Fatalf("portal BaseURL was not updated after redirect: %s", portal.BaseURL.String())
	}
	result, err := client.Login(context.Background(), bootstrap, "student", "p@ssw0rd", "auto", bootstrap.Services[0])
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected login success, got %#v", result)
	}
}

func TestClientRejectsCrossHostAndDowngradeRedirectsAndMarksTransientErrors(t *testing.T) {
	crossHost := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, "https://other.example.test/eportal/InterFace.do?method=pageInfo", http.StatusFound)
	}))
	defer crossHost.Close()

	landing, _ := url.Parse(crossHost.URL + "/eportal/index.jsp?wlanuserip=1&mac=aa")
	portal, _ := ParseLanding(landing)
	client := NewClient(time.Second, nil)
	if _, err := client.Bootstrap(context.Background(), portal); err == nil {
		t.Fatal("expected cross-host API redirect to fail")
	} else {
		var transient *TransientError
		if errors.As(err, &transient) {
			t.Fatalf("cross-host redirect should not be transient: %v", err)
		}
	}

	downgrade := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		parsed, _ := url.Parse("http://" + request.Host + request.URL.RequestURI())
		http.Redirect(writer, request, parsed.String(), http.StatusFound)
	}))
	defer downgrade.Close()
	downgradeLanding, _ := url.Parse(downgrade.URL + "/eportal/index.jsp?wlanuserip=1&mac=aa")
	downgradePortal, _ := ParseLanding(downgradeLanding)
	tlsClient := NewClient(time.Second, nil)
	tlsClient.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	if _, err := tlsClient.Bootstrap(context.Background(), downgradePortal); err == nil || !strings.Contains(err.Error(), "downgraded") {
		t.Fatalf("expected HTTPS->HTTP downgrade to fail, got %v", err)
	}

	badGateway := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusBadGateway)
	}))
	defer badGateway.Close()
	transientLanding, _ := url.Parse(badGateway.URL + "/eportal/index.jsp?wlanuserip=1&mac=aa")
	transientPortal, _ := ParseLanding(transientLanding)
	_, err := client.Bootstrap(context.Background(), transientPortal)
	var transient *TransientError
	if !errors.As(err, &transient) {
		t.Fatalf("expected HTTP 502 to wrap TransientError, got %v", err)
	}
}
