package app

import (
	"context"
	cryptorand "crypto/rand"
	"time"

	"github.com/refined-fish/ruijie-auth/internal/discovery"
)

func (e *Engine) Run(ctx context.Context) Event {
	last := e.EnsureOnline(ctx)
	failures := 0
	retryDelay := e.cfg.RetryFirst
	var nextRetry time.Time
	var nextKeepalive time.Time
	if e.session.KeepaliveMinutes > 0 {
		nextKeepalive = e.now().Add(time.Duration(e.session.KeepaliveMinutes) * time.Minute)
	}
	if !last.OK && isServerRejection(last.Code) && retryDelay > 0 {
		delay := withJitter(retryDelay)
		nextRetry = e.futureAfter(delay)
		retryDelay = nextBackoff(retryDelay, e.cfg.RetryLimit)
		last = e.event(false, last.State, last.Code, true, last.InteractionRequired, last.Message, nextRetry, nil)
	}

	ticker := time.NewTicker(e.cfg.ProbeEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return e.event(true, "stopped", "stopped", false, false, "daemon stopped", time.Time{}, nil)
		case now := <-ticker.C:
			if !nextKeepalive.IsZero() && !now.Before(nextKeepalive) && e.portal != nil && e.session.UserIndex != "" {
				if err := e.portalAPI.Keepalive(ctx, e.portal, e.session.UserIndex); err != nil {
					last = e.event(false, "degraded", "keepalive_failed", true, false, "portal keepalive failed; connectivity will be checked", time.Time{}, nil)
				} else {
					last = e.event(true, "online", "keepalive_succeeded", false, false, "portal keepalive succeeded", time.Time{}, nil)
				}
				nextKeepalive = e.futureAfter(time.Duration(e.session.KeepaliveMinutes) * time.Minute)
			}

			outcome := e.discovery.Check(ctx)
			switch outcome.Status {
			case discovery.Online:
				failures = 0
				retryDelay = e.cfg.RetryFirst
				nextRetry = time.Time{}
				if e.lastState.State != "online" {
					last = e.event(true, "online", "online", false, false, "internet access is available", time.Time{}, nil)
				}
				if nextKeepalive.IsZero() && e.session.KeepaliveMinutes > 0 {
					nextKeepalive = e.futureAfter(time.Duration(e.session.KeepaliveMinutes) * time.Minute)
				}
			case discovery.CaptivePortal:
				failures++
				if failures < e.cfg.FailureThreshold {
					last = e.event(false, "degraded", "probe_failed", true, false, "captive portal detected; waiting for the failure threshold", e.futureAfter(e.cfg.ProbeEvery), map[string]int{"consecutive_failures": failures})
					continue
				}
				if !nextRetry.IsZero() && now.Before(nextRetry) {
					continue
				}
				last = e.authenticate(ctx, outcome.Landing)
				if last.OK {
					failures = 0
					retryDelay = e.cfg.RetryFirst
					nextRetry = time.Time{}
					if e.session.KeepaliveMinutes > 0 {
						nextKeepalive = e.futureAfter(time.Duration(e.session.KeepaliveMinutes) * time.Minute)
					}
				} else if isServerRejection(last.Code) && retryDelay > 0 {
					delay := withJitter(retryDelay)
					nextRetry = e.futureAfter(delay)
					retryDelay = nextBackoff(retryDelay, e.cfg.RetryLimit)
					last = e.event(false, last.State, last.Code, true, last.InteractionRequired, last.Message, nextRetry, nil)
				} else {
					nextRetry = time.Time{}
					last = e.event(false, last.State, last.Code, true, last.InteractionRequired, last.Message, e.futureAfter(e.cfg.ProbeEvery), nil)
				}
			case discovery.NetworkUnavailable:
				failures++
				if e.lastState.Code != "network_unavailable" {
					last = e.event(false, "network_unavailable", "network_unavailable", true, false, "network is unavailable; authentication was not attempted", e.futureAfter(e.cfg.ProbeEvery), nil)
				}
			default:
				failures++
				if e.lastState.Code != "restricted_network" {
					last = e.event(false, "restricted", "restricted_network", true, false, "network is restricted but no supported portal was found", e.futureAfter(e.cfg.ProbeEvery), nil)
				}
			}
		}
	}
}

func isServerRejection(code string) bool {
	switch code {
	case "credentials_rejected",
		"service_rejected",
		"captcha_required",
		"already_online",
		"login_failed",
		"unsupported_password_characters",
		"unsupported_password_length":
		return true
	default:
		return false
	}
}

func nextBackoff(current, limit time.Duration) time.Duration {
	if current <= 0 {
		return limit
	}
	next := current * 2
	if limit > 0 && next > limit {
		return limit
	}
	return next
}

func (e *Engine) futureAfter(duration time.Duration) time.Time {
	return e.now().Add(duration)
}

func withJitter(duration time.Duration) time.Duration {
	var sample [1]byte
	if _, err := cryptorand.Read(sample[:]); err != nil {
		return duration
	}
	// Scale to 80%-120% without floating point drift.
	percent := 80 + int(sample[0])%41
	return duration * time.Duration(percent) / 100
}
