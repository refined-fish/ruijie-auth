package discovery

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/refined-fish/ruijie-auth/internal/config"
)

type Status string

const (
	Online             Status = "online"
	CaptivePortal      Status = "captive_portal"
	NetworkUnavailable Status = "network_unavailable"
	Restricted         Status = "restricted"
)

type Outcome struct {
	Status        Status
	Landing       *url.URL
	OnlineMatches int
	Responses     int
	Err           error
}

type Discoverer struct {
	client  *http.Client
	probes  []config.Probe
	timeout time.Duration
}

func New(probes []config.Probe, timeout time.Duration) *Discoverer {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Captive portal traffic must use the selected machine's direct route. A
	// desktop proxy could otherwise make a disconnected client look online.
	transport.Proxy = nil
	transport.DialContext = (&net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}).DialContext
	transport.ResponseHeaderTimeout = timeout

	return &Discoverer{
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		probes:  append([]config.Probe(nil), probes...),
		timeout: timeout,
	}
}

func (d *Discoverer) Check(ctx context.Context) Outcome {
	result := Outcome{}
	type probeResult struct {
		matched   bool
		responded bool
		landing   *url.URL
		err       error
	}
	results := make(chan probeResult, len(d.probes))
	for _, probe := range d.probes {
		probe := probe
		go func() {
			probeContext, cancel := context.WithTimeout(ctx, d.timeout)
			defer cancel()
			matched, responded, landing, err := d.checkProbe(probeContext, probe)
			results <- probeResult{matched: matched, responded: responded, landing: landing, err: err}
		}()
	}

	var firstErr error
	for range d.probes {
		probe := <-results
		if probe.err != nil {
			if firstErr == nil {
				firstErr = probe.err
			}
			continue
		}
		if probe.responded {
			result.Responses++
		}
		if probe.matched {
			result.OnlineMatches++
		}
		if probe.landing != nil && result.Landing == nil {
			result.Status = CaptivePortal
			result.Landing = probe.landing
		}
	}
	if result.Landing != nil {
		return result
	}

	needed := 2
	if len(d.probes) < needed {
		needed = len(d.probes)
	}
	if result.OnlineMatches >= needed {
		result.Status = Online
		return result
	}
	result.Err = firstErr
	if result.Responses == 0 {
		result.Status = NetworkUnavailable
	} else {
		result.Status = Restricted
	}
	return result
}

func (d *Discoverer) checkProbe(ctx context.Context, probe config.Probe) (bool, bool, *url.URL, error) {
	current, err := url.Parse(probe.URL)
	if err != nil {
		return false, false, nil, err
	}
	seen := map[string]bool{}
	for hop := 0; hop < 5; hop++ {
		if seen[current.String()] {
			return false, true, nil, errors.New("redirect loop while probing")
		}
		seen[current.String()] = true

		request, err := http.NewRequestWithContext(ctx, http.MethodGet, current.String(), nil)
		if err != nil {
			return false, false, nil, err
		}
		request.Header.Set("User-Agent", "ruijie-auth/1")
		request.Header.Set("Accept", "text/html,*/*;q=0.8")
		response, err := d.client.Do(request)
		if err != nil {
			return false, false, nil, err
		}
		body, readErr := readLimited(response.Body, 256<<10)
		response.Body.Close()
		if readErr != nil {
			return false, true, nil, readErr
		}

		if hop == 0 && matchesExpected(response.StatusCode, body, probe) {
			return true, true, nil, nil
		}

		candidates := candidateURLs(current, response, body)
		for _, candidate := range candidates {
			if isEPortalLanding(candidate) {
				return false, true, candidate, nil
			}
		}
		if len(candidates) == 0 {
			return false, true, nil, nil
		}
		current = candidates[0]
	}
	return false, true, nil, fmt.Errorf("too many redirects while probing %s", probe.URL)
}

func readLimited(reader io.Reader, limit int64) ([]byte, error) {
	limited := io.LimitReader(reader, limit+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("response body exceeds limit")
	}
	return body, nil
}

func matchesExpected(status int, body []byte, probe config.Probe) bool {
	if status != probe.Status {
		return false
	}
	text := strings.TrimSpace(string(body))
	if probe.BodyEquals != "" && text != probe.BodyEquals {
		return false
	}
	if probe.BodyContains != "" && !strings.Contains(text, probe.BodyContains) {
		return false
	}
	return true
}

var (
	metaRefreshRE = regexp.MustCompile(`(?is)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["'][^"']*?url\s*=\s*([^"';>]+)`)
	locationRE    = regexp.MustCompile(`(?is)(?:window\.|top\.)?(?:self\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']`)
	replaceRE     = regexp.MustCompile(`(?is)(?:window\.)?location\.replace\s*\(\s*["']([^"']+)["']\s*\)`)
	httpURLRE     = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
)

func candidateURLs(base *url.URL, response *http.Response, body []byte) []*url.URL {
	values := make([]string, 0, 4)
	if location := response.Header.Get("Location"); location != "" {
		values = append(values, location)
	}
	text := html.UnescapeString(string(body))
	for _, expression := range []*regexp.Regexp{metaRefreshRE, locationRE, replaceRE} {
		for _, match := range expression.FindAllStringSubmatch(text, 4) {
			if len(match) > 1 {
				values = append(values, strings.TrimSpace(match[1]))
			}
		}
	}
	values = append(values, httpURLRE.FindAllString(text, 4)...)

	seen := map[string]bool{}
	result := make([]*url.URL, 0, len(values))
	for _, raw := range values {
		raw = strings.Trim(raw, " \t\r\n\"'")
		parsed, err := url.Parse(raw)
		if err != nil {
			continue
		}
		resolved := base.ResolveReference(parsed)
		if (resolved.Scheme != "http" && resolved.Scheme != "https") || resolved.Hostname() == "" {
			continue
		}
		if !seen[resolved.String()] {
			seen[resolved.String()] = true
			result = append(result, resolved)
		}
	}
	return result
}

func isEPortalLanding(candidate *url.URL) bool {
	path := strings.ToLower(candidate.EscapedPath())
	if !strings.HasSuffix(path, "/eportal/index.jsp") {
		return false
	}
	query := candidate.Query()
	return candidate.RawQuery != "" && (query.Has("wlanuserip") || query.Has("wlanacname") || query.Has("nasip"))
}
