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
	scheduledMode := e.cfg.Mode == "scheduled" || e.cfg.Mode == "guard_and_scheduled"
	var nextRefresh time.Time
	if scheduledMode {
		nextRefresh = nextScheduledAfter(e.now(), e.cfg.RefreshClockMins)
	}
	if scheduledMode && !nextRefresh.IsZero() && last.OK && last.NextActionAt == "" {
		last = e.event(true, "online", last.Code, false, false, last.Message, nextRefresh, nil)
	}
	var nextKeepalive time.Time
	if e.session.KeepaliveMinutes > 0 {
		nextKeepalive = e.now().Add(time.Duration(e.session.KeepaliveMinutes) * time.Minute)
	}
	// A scheduled-only daemon must temporarily enter recovery mode whenever its
	// startup check fails, including while OpenWrt is still bringing networking
	// up. Otherwise the first network_unavailable result would leave it asleep
	// until the next scheduled refresh.
	needsRecovery := !last.OK
	authBlocked := !last.OK && !last.Retryable

	ticker := time.NewTicker(e.cfg.ProbeEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return e.event(true, "stopped", "stopped", false, false, "daemon stopped", time.Time{}, nil)
		case now := <-ticker.C:
			if scheduledMode && !nextRefresh.IsZero() && !now.Before(nextRefresh) {
				if !e.scheduledRefreshAllowed() {
					last = e.event(true, "online", "scheduled_refresh_skipped_unverified_credentials", false, true, "scheduled refresh was skipped because this process has not yet authenticated with the configured credentials; the current session was left untouched", time.Time{}, nil)
				} else {
					last = e.Refresh(ctx)
					needsRecovery = !last.OK
					authBlocked = !last.OK && !last.Retryable
					if last.OK {
						failures = 0
						retryDelay = e.cfg.RetryFirst
						nextRetry = time.Time{}
					}
				}
				nextRefresh = nextScheduledAfter(e.now().Add(time.Minute), e.cfg.RefreshClockMins)
				if last.OK && e.session.KeepaliveMinutes > 0 {
					nextKeepalive = e.futureAfter(time.Duration(e.session.KeepaliveMinutes) * time.Minute)
				}
			}

			if !nextKeepalive.IsZero() && !now.Before(nextKeepalive) && e.portal != nil && e.session.UserIndex != "" {
				if err := e.portalAPI.Keepalive(ctx, e.portal, e.session.UserIndex); err != nil {
					last = e.event(false, "degraded", "keepalive_failed", true, false, "portal keepalive failed; connectivity will be checked", time.Time{}, nil)
					needsRecovery = true
				} else {
					last = e.event(true, "online", "keepalive_succeeded", false, false, "portal keepalive succeeded", time.Time{}, nil)
				}
				nextKeepalive = e.futureAfter(time.Duration(e.session.KeepaliveMinutes) * time.Minute)
			}

			guardMode := e.cfg.Mode == "guard" || e.cfg.Mode == "guard_and_scheduled" || needsRecovery
			if !guardMode {
				continue
			}
			outcome := e.discovery.Check(ctx)
			switch outcome.Status {
			case discovery.Online:
				failures = 0
				retryDelay = e.cfg.RetryFirst
				nextRetry = time.Time{}
				needsRecovery = false
				authBlocked = false
				if e.lastState.State != "online" {
					last = e.event(true, "online", "online", false, false, "internet access is available", nextRefresh, nil)
				}
				if nextKeepalive.IsZero() && e.session.KeepaliveMinutes > 0 {
					nextKeepalive = e.futureAfter(time.Duration(e.session.KeepaliveMinutes) * time.Minute)
				}
			case discovery.CaptivePortal:
				failures++
				if authBlocked {
					continue
				}
				if failures < e.cfg.FailureThreshold {
					last = e.event(false, "degraded", "probe_failed", true, false, "captive portal detected; waiting for the failure threshold", e.futureAfter(e.cfg.ProbeEvery), map[string]int{"consecutive_failures": failures})
					continue
				}
				if !nextRetry.IsZero() && now.Before(nextRetry) {
					continue
				}
				last = e.authenticate(ctx, outcome.Landing, true)
				if last.OK {
					failures = 0
					retryDelay = e.cfg.RetryFirst
					nextRetry = time.Time{}
					needsRecovery = false
					if e.session.KeepaliveMinutes > 0 {
						nextKeepalive = e.futureAfter(time.Duration(e.session.KeepaliveMinutes) * time.Minute)
					}
				} else if last.Retryable {
					delay := withJitter(retryDelay)
					if last.Code == "portal_unsupported" {
						unsupportedWait := e.cfg.RetryLimit
						if unsupportedWait <= 0 {
							unsupportedWait = retryDelay
						}
						delay = withJitter(unsupportedWait)
					} else {
						retryDelay *= 2
						if e.cfg.RetryLimit > 0 && retryDelay > e.cfg.RetryLimit {
							retryDelay = e.cfg.RetryLimit
						}
					}
					nextRetry = e.futureAfter(delay)
					last = e.event(false, last.State, last.Code, true, last.InteractionRequired, last.Message, nextRetry, nil)
				} else {
					authBlocked = true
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

func (e *Engine) futureAfter(duration time.Duration) time.Time {
	return e.now().Add(duration)
}

func (e *Engine) scheduledRefreshAllowed() bool {
	return e.credentialsVerified || e.cfg.AllowUnverifiedScheduledRefresh
}

func nextScheduledAfter(now time.Time, clockMinutes []int) time.Time {
	var best time.Time
	for dayOffset := 0; dayOffset <= 1; dayOffset++ {
		day := now.AddDate(0, 0, dayOffset)
		for _, minute := range clockMinutes {
			candidate := time.Date(day.Year(), day.Month(), day.Day(), minute/60, minute%60, 0, 0, now.Location())
			if !candidate.After(now) {
				continue
			}
			if best.IsZero() || candidate.Before(best) {
				best = candidate
			}
		}
		if !best.IsZero() {
			break
		}
	}
	return best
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
