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
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, preferIPv4Network(network, addr), addr)
	}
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

func (d *Discoverer) Check(ctx context.Context) Outcome {
	result := Outcome{}
	type probeResult struct {
		matched   bool
		responded bool
		landing   *url.URL
		err       error
	}
	needed := 2
	if len(d.probes) < needed {
		needed = len(d.probes)
	}
	probeCtx, cancelAll := context.WithCancel(ctx)
	defer cancelAll()

	results := make(chan probeResult, len(d.probes))
	for _, probe := range d.probes {
		probe := probe
		go func() {
			perProbeCtx, cancel := context.WithTimeout(probeCtx, d.timeout)
			defer cancel()
			matched, responded, landing, err := d.checkProbe(perProbeCtx, probe)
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
			cancelAll()
			return result
		}
		if needed > 0 && result.OnlineMatches >= needed {
			result.Status = Online
			cancelAll()
			return result
		}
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
	for hop := 0; hop < 8; hop++ {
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
			if hop > 0 && isEPortalLanding(current) {
				return false, true, nil, err
			}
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

		if isEPortalLanding(current) {
			if next := nextEPortalLanding(current, response, body); next != nil && next.String() != current.String() {
				current = next
				continue
			}
			return false, true, current, nil
		}

		candidates := candidateURLs(current, response, body)
		var landingCandidate *url.URL
		for _, candidate := range candidates {
			if isEPortalLanding(candidate) {
				landingCandidate = candidate
				break
			}
		}
		if landingCandidate != nil {
			current = landingCandidate
			continue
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

func nextEPortalLanding(current *url.URL, response *http.Response, body []byte) *url.URL {
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		if location := strings.TrimSpace(response.Header.Get("Location")); location != "" {
			if parsed, err := url.Parse(location); err == nil {
				resolved := current.ResolveReference(parsed)
				if (resolved.Scheme == "http" || resolved.Scheme == "https") && resolved.Hostname() != "" {
					if resolved.RawQuery == "" && current.RawQuery != "" && strings.EqualFold(resolved.Hostname(), current.Hostname()) {
						resolved.RawQuery = current.RawQuery
					}
					if isEPortalLanding(resolved) {
						return resolved
					}
				}
			}
		}
	}
	text := html.UnescapeString(string(body))
	for _, expression := range []*regexp.Regexp{metaRefreshRE, locationRE, replaceRE} {
		for _, match := range expression.FindAllStringSubmatch(text, 4) {
			if len(match) <= 1 {
				continue
			}
			raw := strings.Trim(strings.TrimSpace(match[1]), "\"'")
			parsed, err := url.Parse(raw)
			if err != nil {
				continue
			}
			resolved := current.ResolveReference(parsed)
			if (resolved.Scheme != "http" && resolved.Scheme != "https") || resolved.Hostname() == "" {
				continue
			}
			if isEPortalLanding(resolved) {
				return resolved
			}
		}
	}
	return nil
}

func isEPortalLanding(candidate *url.URL) bool {
	path := strings.ToLower(candidate.EscapedPath())
	if !strings.HasSuffix(path, "/eportal/index.jsp") {
		return false
	}
	query := candidate.Query()
	return candidate.RawQuery != "" && (query.Has("wlanuserip") || query.Has("wlanacname") || query.Has("nasip"))
}
