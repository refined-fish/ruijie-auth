package eportal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxResponseBody = 1 << 20

type Client struct {
	http         *http.Client
	trustedHosts map[string]bool
}

func NewClient(timeout time.Duration, trustedHosts []string) *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, preferIPv4Network(network, addr), addr)
	}
	transport.ResponseHeaderTimeout = timeout
	trusted := make(map[string]bool, len(trustedHosts))
	for _, host := range trustedHosts {
		trusted[strings.ToLower(host)] = true
	}
	return &Client{
		http: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		trustedHosts: trusted,
	}
}

func preferIPv4Network(network, addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			return network
		}
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		return "tcp4"
	default:
		return network
	}
}

func (c *Client) Bootstrap(ctx context.Context, portal *Portal) (*Bootstrap, error) {
	if portal.RawQuery == "" {
		return nil, errors.New("portal network context is empty")
	}
	if err := c.checkTrusted(portal); err != nil {
		return nil, err
	}
	page, err := c.pageInfo(ctx, portal)
	if err != nil {
		return nil, fmt.Errorf("pageInfo fingerprint failed: %w", err)
	}
	services, err := c.services(ctx, portal)
	if err != nil {
		return nil, fmt.Errorf("getServices fingerprint failed: %w", err)
	}
	return &Bootstrap{Portal: portal, PageInfo: page, Services: services}, nil
}

func (c *Client) checkTrusted(portal *Portal) error {
	if len(c.trustedHosts) == 0 {
		return nil
	}
	host := strings.ToLower(portal.BaseURL.Host)
	hostname := strings.ToLower(portal.BaseURL.Hostname())
	if !c.trustedHosts[host] && !c.trustedHosts[hostname] {
		return ErrUntrustedPortal
	}
	return nil
}

func (c *Client) pageInfo(ctx context.Context, portal *Portal) (PageInfo, error) {
	body := "queryString=" + encodeTwice(portal.RawQuery)
	response, err := c.request(ctx, http.MethodPost, portal.Endpoint("InterFace.do?method=pageInfo"), body, portal)
	if err != nil {
		return PageInfo{}, err
	}
	var raw map[string]any
	if err := decodeJSON(response, &raw); err != nil {
		return PageInfo{}, err
	}
	value, exists := raw["passwordEncrypt"]
	if !exists {
		return PageInfo{}, errors.New("passwordEncrypt is absent")
	}
	encrypt, err := flexibleBool(value)
	if err != nil {
		return PageInfo{}, fmt.Errorf("invalid passwordEncrypt: %w", err)
	}
	page := PageInfo{
		PasswordEncrypt:   encrypt,
		PublicKeyExponent: stringValue(raw["publicKeyExponent"]),
		PublicKeyModulus:  stringValue(raw["publicKeyModulus"]),
	}
	page.CaptchaRequired, _ = flexibleBool(raw["isCheckSmsAuth"])
	if page.PasswordEncrypt {
		if !hexRE.MatchString(page.PublicKeyExponent) || !hexRE.MatchString(page.PublicKeyModulus) || len(page.PublicKeyModulus) < 128 {
			return PageInfo{}, errors.New("portal requested encryption but supplied an invalid RSA public key")
		}
	}
	return page, nil
}

type serviceWire struct {
	Name        string `json:"serviceName"`
	DisplayName string `json:"serviceShowName"`
	Default     any    `json:"serviceDefault"`
}

func (c *Client) services(ctx context.Context, portal *Portal) ([]Service, error) {
	endpoint := portal.Endpoint("InterFace.do") + "?method=getServices&queryString=" + encodeTwice(portal.RawQuery)
	response, err := c.request(ctx, http.MethodPost, endpoint, "", portal)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := decodeJSON(response, &raw); err != nil {
		return nil, err
	}
	services, err := parseServices(raw["serviceJson"])
	if err != nil || len(services) == 0 {
		services = parseServicesHTML(stringValue(raw["serviceContent"]))
		if len(services) == 0 {
			services = parseServicesHTML(stringValue(raw["defaultService"]))
		}
	}
	if len(services) == 0 {
		return nil, errors.New("portal returned no usable services")
	}
	return services, nil
}

func parseServices(value any) ([]Service, error) {
	var data []byte
	switch typed := value.(type) {
	case string:
		data = []byte(typed)
	case []any:
		var err error
		data, err = json.Marshal(typed)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("serviceJson has an unsupported type")
	}
	var wire []serviceWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return nil, err
	}
	result := make([]Service, 0, len(wire))
	for _, item := range wire {
		item.Name = strings.TrimSpace(item.Name)
		item.DisplayName = strings.TrimSpace(item.DisplayName)
		if item.Name == "" || item.DisplayName == "" {
			continue
		}
		isDefault, _ := flexibleBool(item.Default)
		result = append(result, Service{Name: item.Name, DisplayName: item.DisplayName, Default: isDefault})
	}
	return result, nil
}

var serviceHTMLRE = regexp.MustCompile(`(?is)<div[^>]+id=["']selectDisname["'][^>]*>([^<]+)</div>\s*<input[^>]+id=["']net_access_type["'][^>]+value=["']([^"']+)["']`)

func parseServicesHTML(raw string) []Service {
	result := []Service{}
	for _, match := range serviceHTMLRE.FindAllStringSubmatch(raw, -1) {
		if len(match) == 3 {
			result = append(result, Service{Name: strings.TrimSpace(match[2]), DisplayName: strings.TrimSpace(match[1])})
		}
	}
	return result
}

func ResolveService(requested string, available []Service) (Service, error) {
	requested = strings.TrimSpace(requested)
	matches := make([]Service, 0, 1)
	for _, service := range available {
		if strings.EqualFold(requested, service.Name) || strings.EqualFold(requested, service.DisplayName) {
			matches = append(matches, service)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return Service{}, errors.New("configured service is ambiguous")
	}
	return Service{}, errors.New("configured service is not offered by the current portal")
}

func (c *Client) Login(ctx context.Context, bootstrap *Bootstrap, username, password, passwordMode string, service Service) (AuthResult, error) {
	page := bootstrap.PageInfo
	passwordField := password
	encrypt := page.PasswordEncrypt
	switch passwordMode {
	case "auto", "":
	case "encrypted":
		if !page.PasswordEncrypt {
			return AuthResult{}, ErrEncryptionUnavailable
		}
		encrypt = true
	case "plaintext":
		encrypt = false
	default:
		return AuthResult{}, fmt.Errorf("unsupported password mode %q", passwordMode)
	}
	if encrypt {
		if len([]rune(password)) >= 150 {
			return AuthResult{}, ErrUnsupportedPasswordLength
		}
		mac := bootstrap.Portal.MAC
		if mac == "" {
			mac = "111111111"
		}
		var err error
		passwordField, err = rsaEncryptString(password+">"+mac, page.PublicKeyModulus, page.PublicKeyExponent)
		if err != nil {
			return AuthResult{}, fmt.Errorf("encrypt password: %w", err)
		}
	}
	body := strings.Join([]string{
		"userId=" + encodeTwice(username),
		"password=" + encodeTwice(passwordField),
		"service=" + encodeTwice(service.Name),
		"queryString=" + encodeTwice(bootstrap.Portal.RawQuery),
		"operatorPwd=",
		"operatorUserId=",
		"validcode=",
		"passwordEncrypt=" + encodeTwice(strconv.FormatBool(encrypt)),
	}, "&")
	response, err := c.request(ctx, http.MethodPost, bootstrap.Portal.Endpoint("InterFace.do?method=login"), body, bootstrap.Portal)
	if err != nil {
		return AuthResult{}, err
	}
	return parseAuthResult(response, username)
}

func parseAuthResult(response []byte, username string) (AuthResult, error) {
	var raw map[string]any
	if err := decodeJSON(response, &raw); err != nil {
		return AuthResult{}, err
	}
	result := strings.ToLower(strings.TrimSpace(stringValue(raw["result"])))
	message := sanitizeMessage(stringValue(raw["message"]), username)
	auth := AuthResult{
		Success:          result == "success",
		Code:             "login_failed",
		Message:          message,
		Retryable:        true,
		UserIndex:        stringValue(raw["userIndex"]),
		KeepaliveMinutes: flexibleInt(raw["keepaliveInterval"]),
	}
	if auth.Success {
		auth.Code = "authenticated"
		auth.Retryable = false
		if auth.Message == "" {
			auth.Message = "authentication accepted"
		}
		return auth, nil
	}
	lower := strings.ToLower(message)
	switch {
	case stringValue(raw["validCodeUrl"]) != "" || strings.Contains(lower, "验证码") || strings.Contains(lower, "captcha"):
		auth.Code = "captcha_required"
		auth.InteractionRequired = true
		auth.Retryable = false
	case strings.Contains(lower, "密码") || strings.Contains(lower, "口令") || strings.Contains(lower, "password"):
		auth.Code = "credentials_rejected"
		auth.Retryable = false
	case strings.Contains(lower, "在线") || strings.Contains(lower, "already online") || strings.Contains(lower, "重复登录"):
		auth.Code = "already_online"
		auth.Retryable = false
	case strings.Contains(lower, "服务") || strings.Contains(lower, "运营商") || strings.Contains(lower, "service"):
		auth.Code = "service_rejected"
		auth.Retryable = false
	}
	if auth.Message == "" {
		auth.Message = "portal rejected authentication"
	}
	return auth, nil
}

func (c *Client) GetOnlineInfo(ctx context.Context, portal *Portal, userIndex string) (OnlineInfo, error) {
	response, err := c.request(ctx, http.MethodPost, portal.Endpoint("InterFace.do?method=getOnlineUserInfo"), "userIndex="+encodeURIComponent(userIndex), portal)
	if err != nil {
		return OnlineInfo{}, err
	}
	var raw map[string]any
	if err := decodeJSON(response, &raw); err != nil {
		return OnlineInfo{}, err
	}
	return OnlineInfo{
		Result:           strings.ToLower(strings.TrimSpace(stringValue(raw["result"]))),
		Message:          sanitizeMessage(stringValue(raw["message"]), ""),
		KeepaliveMinutes: flexibleInt(raw["keepaliveInterval"]),
	}, nil
}

func (c *Client) Keepalive(ctx context.Context, portal *Portal, userIndex string) error {
	response, err := c.request(ctx, http.MethodPost, portal.Endpoint("InterFace.do?method=keepalive"), "userIndex="+encodeURIComponent(userIndex), portal)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(response)) == 0 {
		return nil
	}
	var raw map[string]any
	if err := decodeJSON(response, &raw); err != nil {
		return err
	}
	result := strings.ToLower(stringValue(raw["result"]))
	if result != "" && result != "success" {
		return errors.New("portal rejected keepalive")
	}
	return nil
}

func (c *Client) Logout(ctx context.Context, portal *Portal, userIndex string) error {
	if userIndex == "" {
		return errors.New("cannot logout without userIndex")
	}
	response, err := c.request(ctx, http.MethodPost, portal.Endpoint("InterFace.do?method=logout"), "userIndex="+encodeURIComponent(userIndex), portal)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(response)) == 0 {
		return nil
	}
	var raw map[string]any
	if err := decodeJSON(response, &raw); err != nil {
		return err
	}
	result := strings.ToLower(stringValue(raw["result"]))
	if result != "" && result != "success" {
		return errors.New("portal rejected logout")
	}
	return nil
}

func (c *Client) RecoverSession(ctx context.Context, portal *Portal) (Session, error) {
	if err := c.checkTrusted(portal); err != nil {
		return Session{}, err
	}
	current, _ := url.Parse(portal.Endpoint("redirectortosuccess.jsp"))
	for hop := 0; hop < 3; hop++ {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, current.String(), nil)
		if err != nil {
			return Session{}, err
		}
		response, err := c.http.Do(request)
		if err != nil {
			return Session{}, err
		}
		io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		response.Body.Close()
		location := response.Header.Get("Location")
		if location == "" {
			return Session{}, errors.New("portal did not expose an online session")
		}
		next, err := current.Parse(location)
		if err != nil || !sameOrigin(portal.BaseURL, next) {
			return Session{}, errors.New("portal session redirect left the trusted origin")
		}
		if strings.HasSuffix(strings.ToLower(next.Path), "/eportal/success.jsp") {
			userIndex := next.Query().Get("userIndex")
			if userIndex == "" {
				return Session{}, errors.New("success redirect lacks userIndex")
			}
			return Session{UserIndex: userIndex, KeepaliveMinutes: flexibleInt(next.Query().Get("keepaliveInterval"))}, nil
		}
		current = next
	}
	return Session{}, errors.New("too many redirects while recovering session")
}

func (c *Client) request(ctx context.Context, method, endpoint, form string, portal *Portal) ([]byte, error) {
	currentURL, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	for hop := 0; hop < 3; hop++ {
		request, err := http.NewRequestWithContext(ctx, method, currentURL.String(), strings.NewReader(form))
		if err != nil {
			return nil, err
		}
		request.Header.Set("Accept", "application/json,text/javascript,*/*;q=0.8")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
		request.Header.Set("User-Agent", "ruijie-auth/1")
		if portal != nil {
			request.Header.Set("Origin", portal.Origin)
			if portal.Landing != nil {
				request.Header.Set("Referer", portal.Landing.String())
			}
		}
		response, err := c.http.Do(request)
		if err != nil {
			return nil, &TransientError{Err: err}
		}
		if isRedirectStatus(response.StatusCode) {
			io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
			response.Body.Close()
			location := strings.TrimSpace(response.Header.Get("Location"))
			if location == "" {
				return nil, fmt.Errorf("portal returned HTTP %d without Location", response.StatusCode)
			}
			next, err := currentURL.Parse(location)
			if err != nil {
				return nil, fmt.Errorf("portal returned invalid redirect URL: %w", err)
			}
			if (next.Scheme != "http" && next.Scheme != "https") || !strings.EqualFold(next.Hostname(), currentURL.Hostname()) {
				return nil, errors.New("portal API redirect left the current host")
			}
			if strings.EqualFold(currentURL.Scheme, "https") && !strings.EqualFold(next.Scheme, "https") {
				return nil, errors.New("portal API redirect downgraded HTTPS to HTTP")
			}
			if len(c.trustedHosts) > 0 {
				nextHost := strings.ToLower(next.Host)
				nextHostname := strings.ToLower(next.Hostname())
				if !c.trustedHosts[nextHost] && !c.trustedHosts[nextHostname] {
					return nil, ErrUntrustedPortal
				}
			}
			if portal != nil {
				portal.Origin = next.Scheme + "://" + next.Host
				if portal.BaseURL != nil {
					updatedBase := *portal.BaseURL
					updatedBase.Scheme = next.Scheme
					updatedBase.Host = next.Host
					portal.BaseURL = &updatedBase
				}
				if portal.Landing != nil {
					updatedLanding := *portal.Landing
					updatedLanding.Scheme = next.Scheme
					updatedLanding.Host = next.Host
					portal.Landing = &updatedLanding
				}
			}
			currentURL = next
			continue
		}
		if response.StatusCode != http.StatusOK {
			io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
			response.Body.Close()
			statusErr := fmt.Errorf("portal returned HTTP %d", response.StatusCode)
			if isTransientHTTPStatus(response.StatusCode) {
				return nil, &TransientError{Err: statusErr}
			}
			return nil, statusErr
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBody+1))
		response.Body.Close()
		if readErr != nil {
			return nil, &TransientError{Err: readErr}
		}
		if len(body) > maxResponseBody {
			return nil, errors.New("portal response exceeds size limit")
		}
		return body, nil
	}
	return nil, &TransientError{Err: errors.New("too many redirects calling portal API")}
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func isTransientHTTPStatus(code int) bool {
	return code >= http.StatusInternalServerError || code == http.StatusRequestTimeout || code == http.StatusTooManyRequests
}

func decodeJSON(data []byte, target any) error {
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
	if len(data) == 0 {
		return errors.New("portal returned an empty response")
	}
	if err := json.Unmarshal(data, target); err != nil {
		return fmt.Errorf("portal returned malformed JSON: %w", err)
	}
	return nil
}

func flexibleBool(value any) (bool, error) {
	switch typed := value.(type) {
	case nil:
		return false, nil
	case bool:
		return typed, nil
	case string:
		if typed == "" {
			return false, nil
		}
		return strconv.ParseBool(strings.ToLower(strings.TrimSpace(typed)))
	case float64:
		return typed != 0, nil
	default:
		return false, fmt.Errorf("unsupported boolean type %T", value)
	}
}

func flexibleInt(value any) int {
	switch typed := value.(type) {
	case int:
		return typed
	case float64:
		return int(typed)
	case json.Number:
		v, _ := typed.Int64()
		return int(v)
	case string:
		v, _ := strconv.Atoi(strings.TrimSpace(typed))
		return v
	default:
		return 0
	}
}

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return strings.TrimSpace(text)
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func sameOrigin(left, right *url.URL) bool {
	return strings.EqualFold(left.Scheme, right.Scheme) && strings.EqualFold(left.Host, right.Host)
}

func encodeTwice(value string) string {
	return encodeURIComponent(encodeURIComponent(value))
}

func encodeURIComponent(value string) string {
	const hex = "0123456789ABCDEF"
	var builder strings.Builder
	for _, b := range []byte(value) {
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.ContainsRune("-_.!~*'()", rune(b)) {
			builder.WriteByte(b)
		} else {
			builder.WriteByte('%')
			builder.WriteByte(hex[b>>4])
			builder.WriteByte(hex[b&0x0f])
		}
	}
	return builder.String()
}

var (
	hexRE       = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
	sensitiveRE = regexp.MustCompile(`(?i)(?:[0-9a-f]{24,}|(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})`)
)

func sanitizeMessage(message, username string) string {
	message = strings.TrimSpace(message)
	if username != "" {
		message = strings.ReplaceAll(message, username, "<account>")
	}
	message = sensitiveRE.ReplaceAllString(message, "<redacted>")
	if len(message) > 240 {
		message = message[:240] + "..."
	}
	return message
}
