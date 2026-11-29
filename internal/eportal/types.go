package eportal

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
)

var ErrUntrustedPortal = errors.New("portal host is not in trusted_portal_hosts")

type TransientError struct {
	Err error
}

func (e *TransientError) Error() string {
	if e == nil || e.Err == nil {
		return "transient portal error"
	}
	return e.Err.Error()
}

func (e *TransientError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

type Portal struct {
	Origin   string
	BaseURL  *url.URL
	Landing  *url.URL
	RawQuery string
	MAC      string
}

type Service struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Default     bool   `json:"default"`
}

type PageInfo struct {
	PasswordEncrypt   bool
	PublicKeyExponent string
	PublicKeyModulus  string
	CaptchaRequired   bool
}

type Bootstrap struct {
	Portal   *Portal
	PageInfo PageInfo
	Services []Service
}

type AuthResult struct {
	Success             bool
	Code                string
	Message             string
	Retryable           bool
	InteractionRequired bool
	UserIndex           string
	KeepaliveMinutes    int
}

type OnlineInfo struct {
	Result           string
	Message          string
	KeepaliveMinutes int
}

type Session struct {
	UserIndex        string
	KeepaliveMinutes int
}

func ParseLanding(landing *url.URL) (*Portal, error) {
	if landing == nil {
		return nil, fmt.Errorf("missing portal landing URL")
	}
	if landing.Scheme != "http" && landing.Scheme != "https" {
		return nil, fmt.Errorf("unsupported portal scheme %q", landing.Scheme)
	}
	if landing.Hostname() == "" || landing.RawQuery == "" {
		return nil, fmt.Errorf("portal landing URL lacks host or network context")
	}
	if !strings.HasSuffix(strings.ToLower(landing.EscapedPath()), "/eportal/index.jsp") {
		return nil, fmt.Errorf("unsupported portal landing path")
	}
	base := *landing
	base.Path = path.Dir(landing.Path) + "/"
	base.RawPath = ""
	base.RawQuery = ""
	base.Fragment = ""
	return &Portal{
		Origin:   landing.Scheme + "://" + landing.Host,
		BaseURL:  &base,
		Landing:  cloneURL(landing),
		RawQuery: landing.RawQuery,
		MAC:      rawQueryValue(landing.RawQuery, "mac"),
	}, nil
}

func ParseBase(raw string) (*Portal, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("invalid portal hint")
	}
	basePath := "/eportal/"
	lower := strings.ToLower(u.Path)
	if index := strings.Index(lower, "/eportal/"); index >= 0 {
		basePath = u.Path[:index] + "/eportal/"
	}
	u.Path = basePath
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return &Portal{
		Origin:  u.Scheme + "://" + u.Host,
		BaseURL: u,
	}, nil
}

func (p *Portal) Endpoint(relative string) string {
	reference, err := url.Parse(strings.TrimPrefix(relative, "/"))
	if err != nil {
		return ""
	}
	return p.BaseURL.ResolveReference(reference).String()
}

func cloneURL(value *url.URL) *url.URL {
	copy := *value
	return &copy
}

func rawQueryValue(raw, name string) string {
	for _, field := range strings.Split(raw, "&") {
		parts := strings.SplitN(field, "=", 2)
		key, err := url.QueryUnescape(parts[0])
		if err != nil || !strings.EqualFold(key, name) || len(parts) != 2 {
			continue
		}
		return parts[1]
	}
	return ""
}
