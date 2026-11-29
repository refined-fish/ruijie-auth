package app

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	"github.com/refined-fish/ruijie-auth/internal/config"
	"github.com/refined-fish/ruijie-auth/internal/discovery"
	"github.com/refined-fish/ruijie-auth/internal/eportal"
	"github.com/refined-fish/ruijie-auth/internal/state"
)

type Engine struct {
	cfg                 config.Runtime
	discovery           discoveryChecker
	portalAPI           *eportal.Client
	portal              *eportal.Portal
	session             eportal.Session
	service             eportal.Service
	services            []eportal.Service
	credentialsVerified bool
	lastState           state.Snapshot
	sink                func(Event)
	now                 func() time.Time
}

type discoveryChecker interface {
	Check(context.Context) discovery.Outcome
}

func NewEngine(cfg config.Runtime, sink func(Event)) *Engine {
	engine := &Engine{
		cfg:       cfg,
		discovery: discovery.New(cfg.Probes, cfg.Timeout),
		portalAPI: eportal.NewClient(cfg.Timeout, cfg.TrustedPortalHosts),
		sink:      sink,
		now:       time.Now,
	}
	if previous, err := state.Load(cfg.StateFile); err == nil {
		engine.lastState = previous
		if previous.PortalBase != "" {
			engine.portal, _ = eportal.ParseBase(previous.PortalBase)
		}
		for _, service := range previous.AvailableServices {
			engine.services = append(engine.services, eportal.Service{Name: service.Name, DisplayName: service.DisplayName, Default: service.Default})
		}
	}
	if engine.portal == nil && cfg.PortalHint != "" {
		engine.portal, _ = eportal.ParseBase(cfg.PortalHint)
	}
	return engine
}

func (e *Engine) Validate() Event {
	return Event{SchemaVersion: OutputSchemaVersion, OK: true, State: "ready", Code: "config_valid", Message: "configuration is valid", UpdatedAt: e.now().UTC()}
}

func (e *Engine) Discover(ctx context.Context) Event {
	outcome := e.discovery.Check(ctx)
	switch outcome.Status {
	case discovery.Online:
		return e.event(true, "online", "online", false, false, "connectivity probes confirm internet access", time.Time{}, map[string]any{"online_matches": outcome.OnlineMatches})
	case discovery.CaptivePortal:
		portal, err := eportal.ParseLanding(outcome.Landing)
		if err != nil {
			return e.event(false, "portal_unsupported", "portal_unsupported", false, false, "captive portal does not match the supported ePortal landing format", time.Time{}, nil)
		}
		bootstrap, err := e.portalAPI.Bootstrap(ctx, portal)
		if err != nil {
			return e.portalError("portal fingerprint validation failed", err)
		}
		e.portal = portal
		e.services = append([]eportal.Service(nil), bootstrap.Services...)
		return e.event(true, "captive_portal", "portal_discovered", false, false, "supported ePortal captive portal discovered", time.Time{}, map[string]any{"portal_base": portal.BaseURL.String(), "services": bootstrap.Services})
	case discovery.NetworkUnavailable:
		return e.event(false, "network_unavailable", "network_unavailable", true, false, "no connectivity probe returned a response", time.Time{}, nil)
	default:
		return e.event(false, "restricted", "restricted_network", true, false, "network responded but internet access and a supported portal were not confirmed", time.Time{}, nil)
	}
}

func (e *Engine) Services(ctx context.Context) Event {
	outcome := e.discovery.Check(ctx)
	if outcome.Status != discovery.CaptivePortal || outcome.Landing == nil {
		if outcome.Status == discovery.Online {
			if len(e.services) > 0 {
				return e.event(true, "online", "services_cached", false, false, "already online; returning the most recently discovered service list", time.Time{}, e.services)
			}
			return e.event(true, "online", "services_unavailable_online", false, false, "already online; no cached service list is available until the captive portal is seen", time.Time{}, nil)
		}
		return e.Discover(ctx)
	}
	portal, err := eportal.ParseLanding(outcome.Landing)
	if err != nil {
		return e.portalError("unsupported portal landing", err)
	}
	bootstrap, err := e.portalAPI.Bootstrap(ctx, portal)
	if err != nil {
		return e.portalError("portal bootstrap failed", err)
	}
	e.portal = portal
	e.services = append([]eportal.Service(nil), bootstrap.Services...)
	return e.event(true, "captive_portal", "services_discovered", false, false, "live services discovered", time.Time{}, bootstrap.Services)
}

func (e *Engine) EnsureOnline(ctx context.Context) Event {
	outcome := e.discovery.Check(ctx)
	switch outcome.Status {
	case discovery.Online:
		return e.event(true, "online", "online", false, false, "internet access is already available", time.Time{}, nil)
	case discovery.CaptivePortal:
		return e.authenticate(ctx, outcome.Landing, true)
	case discovery.NetworkUnavailable:
		return e.event(false, "network_unavailable", "network_unavailable", true, false, "network is unavailable", time.Time{}, nil)
	default:
		return e.event(false, "restricted", "restricted_network", true, false, "network is restricted but no supported ePortal landing was discovered", time.Time{}, nil)
	}
}

func (e *Engine) authenticate(ctx context.Context, landingURL fmt.Stringer, allowKick bool) Event {
	parsed, err := urlFromStringer(landingURL)
	if err != nil {
		return e.portalError("invalid portal landing", err)
	}
	portal, err := eportal.ParseLanding(parsed)
	if err != nil {
		return e.portalError("unsupported portal landing", err)
	}
	bootstrap, err := e.portalAPI.Bootstrap(ctx, portal)
	if err != nil {
		return e.portalError("portal bootstrap failed", err)
	}
	service, err := eportal.ResolveService(e.cfg.Service, bootstrap.Services)
	if err != nil {
		return e.event(false, "interaction_required", "service_rejected", false, true, "configured service is not present in the portal's live service list", time.Time{}, map[string]any{"available_services": bootstrap.Services})
	}
	e.portal = portal
	e.services = append([]eportal.Service(nil), bootstrap.Services...)
	e.service = service
	e.event(false, "authenticating", "authenticating", true, false, "submitting authentication request", time.Time{}, nil)
	result, err := e.portalAPI.Login(ctx, bootstrap, e.cfg.Username, e.cfg.Password, e.cfg.PasswordMode, service)
	if err != nil {
		if errors.Is(err, eportal.ErrUnsupportedPasswordCharacters) {
			return e.event(false, "interaction_required", "unsupported_password_characters", false, true, "this portal's legacy RSA routine cannot safely encode password characters above code point 255", time.Time{}, nil)
		}
		if errors.Is(err, eportal.ErrUnsupportedPasswordLength) {
			return e.event(false, "interaction_required", "unsupported_password_length", false, true, "this portal does not safely define encrypted raw passwords of 150 or more characters", time.Time{}, nil)
		}
		if errors.Is(err, eportal.ErrEncryptionUnavailable) {
			return e.event(false, "interaction_required", "encryption_unavailable", false, true, "password_mode requires encryption but the current portal did not provide it", time.Time{}, nil)
		}
		return e.event(false, "authentication_failed", "login_request_failed", true, false, "authentication request failed", time.Time{}, nil)
	}
	if !result.Success {
		if result.Code == "already_online" && e.cfg.KickOtherSessions && allowKick {
			if result.UserIndex == "" {
				return e.event(false, "interaction_required", "kick_unsupported", false, true, "portal reported another online session but did not supply a safe logout token", time.Time{}, nil)
			}
			if err := e.portalAPI.Logout(ctx, portal, result.UserIndex); err != nil {
				return e.event(false, "authentication_failed", "kick_failed", true, false, "failed to close the server-identified online session", time.Time{}, nil)
			}
			if err := waitContext(ctx, e.cfg.RefreshWait); err != nil {
				return e.event(false, "stopped", "cancelled", true, false, "operation cancelled", time.Time{}, nil)
			}
			return e.authenticateAfterRediscovery(ctx, false)
		}
		return e.event(false, "authentication_failed", result.Code, result.Retryable, result.InteractionRequired, result.Message, time.Time{}, nil)
	}
	e.session = eportal.Session{UserIndex: result.UserIndex, KeepaliveMinutes: result.KeepaliveMinutes}
	e.credentialsVerified = true
	if verify := e.verifyOnline(ctx); !verify.OK {
		return verify
	}
	return e.event(true, "online", "authenticated", false, false, "authentication succeeded and internet access was verified", time.Time{}, nil)
}

func (e *Engine) authenticateAfterRediscovery(ctx context.Context, allowKick bool) Event {
	for attempt := 0; attempt < 8; attempt++ {
		outcome := e.discovery.Check(ctx)
		if outcome.Status == discovery.CaptivePortal && outcome.Landing != nil {
			return e.authenticate(ctx, outcome.Landing, allowKick)
		}
		if outcome.Status == discovery.Online {
			return e.event(true, "online", "online", false, false, "internet access became available", time.Time{}, nil)
		}
		if err := waitContext(ctx, time.Second); err != nil {
			break
		}
	}
	return e.event(false, "authentication_failed", "portal_not_rediscovered", true, false, "supported portal did not reappear after logout", time.Time{}, nil)
}

func (e *Engine) verifyOnline(ctx context.Context) Event {
	if e.portal != nil && e.session.UserIndex != "" {
		for attempt := 0; attempt < 6; attempt++ {
			info, err := e.portalAPI.GetOnlineInfo(ctx, e.portal, e.session.UserIndex)
			if err == nil {
				if info.KeepaliveMinutes > 0 {
					e.session.KeepaliveMinutes = info.KeepaliveMinutes
				}
				if info.Result == "success" {
					return e.event(true, "online", "online_verified", false, false, "portal confirms the session is online", time.Time{}, nil)
				}
				if info.Result != "wait" && info.Result != "" {
					break
				}
			}
			if err := waitContext(ctx, 2*time.Second); err != nil {
				break
			}
		}
	}
	for attempt := 0; attempt < 3; attempt++ {
		if outcome := e.discovery.Check(ctx); outcome.Status == discovery.Online {
			return e.event(true, "online", "online_verified", false, false, "connectivity probes confirm the authenticated session", time.Time{}, nil)
		}
		if err := waitContext(ctx, 2*time.Second); err != nil {
			break
		}
	}
	return e.event(false, "authentication_failed", "verification_failed", true, false, "portal accepted authentication but internet access was not verified", time.Time{}, nil)
}

func (e *Engine) Refresh(ctx context.Context) Event {
	if e.portal == nil {
		return e.event(false, "online", "refresh_context_unavailable", false, true, "scheduled refresh needs a previously discovered portal or portal_hint; current session was left untouched", time.Time{}, nil)
	}
	if e.session.UserIndex == "" {
		if err := e.recoverSession(ctx); err != nil {
			return e.event(false, "online", "refresh_session_unavailable", false, true, "could not safely recover the current session token; current session was left untouched", time.Time{}, nil)
		}
	}
	if err := e.portalAPI.Logout(ctx, e.portal, e.session.UserIndex); err != nil {
		return e.event(false, "online", "logout_failed", true, false, "scheduled refresh could not log out the current session", time.Time{}, nil)
	}
	e.session = eportal.Session{}
	e.event(false, "refreshing", "logged_out_for_refresh", true, false, "current session logged out; waiting for captive portal", time.Time{}, nil)
	if err := waitContext(ctx, e.cfg.RefreshWait); err != nil {
		return e.event(false, "stopped", "cancelled", true, false, "operation cancelled after logout", time.Time{}, nil)
	}
	return e.authenticateAfterRediscovery(ctx, true)
}

func (e *Engine) Logout(ctx context.Context) Event {
	if e.portal == nil {
		return e.event(false, "interaction_required", "portal_context_unavailable", false, true, "logout needs a previously discovered portal or portal_hint", time.Time{}, nil)
	}
	if e.session.UserIndex == "" {
		if err := e.recoverSession(ctx); err != nil {
			return e.event(false, "interaction_required", "session_unavailable", false, true, "no online session token could be recovered", time.Time{}, nil)
		}
	}
	if err := e.portalAPI.Logout(ctx, e.portal, e.session.UserIndex); err != nil {
		return e.event(false, "logout_failed", "logout_failed", true, false, "portal rejected logout", time.Time{}, nil)
	}
	e.session = eportal.Session{}
	return e.event(true, "offline", "logged_out", false, false, "session logged out", time.Time{}, nil)
}

func (e *Engine) recoverSession(ctx context.Context) error {
	if e.portal == nil || e.session.UserIndex != "" {
		if e.session.UserIndex != "" {
			return nil
		}
		return errors.New("portal base is unknown")
	}
	session, err := e.portalAPI.RecoverSession(ctx, e.portal)
	if err != nil {
		return err
	}
	e.session = session
	return nil
}

func (e *Engine) portalError(prefix string, err error) Event {
	if errors.Is(err, eportal.ErrUntrustedPortal) {
		return e.event(false, "portal_unsupported", "portal_untrusted", false, true, prefix+"; portal host is not trusted and credentials were not sent", time.Time{}, nil)
	}
	var transient *eportal.TransientError
	if errors.As(err, &transient) {
		return e.event(false, "authentication_failed", "portal_unreachable", true, false, prefix+"; portal is temporarily unreachable and credentials were not sent", time.Time{}, nil)
	}
	return e.event(false, "portal_unsupported", "portal_unsupported", true, false, prefix+"; credentials were not sent", time.Time{}, nil)
}

func (e *Engine) event(ok bool, stateName, code string, retryable, interaction bool, message string, next time.Time, data any) Event {
	now := e.now().UTC()
	event := Event{
		SchemaVersion:       OutputSchemaVersion,
		OK:                  ok,
		State:               stateName,
		Code:                code,
		Retryable:           retryable,
		InteractionRequired: interaction,
		Message:             message,
		UpdatedAt:           now,
		NextActionAt:        formatOptionalTime(next),
		Data:                data,
	}
	snapshot := state.Snapshot{
		SchemaVersion:       state.SchemaVersion,
		OK:                  ok,
		State:               stateName,
		Code:                code,
		Retryable:           retryable,
		InteractionRequired: interaction,
		Message:             message,
		UpdatedAt:           now,
		NextActionAt:        formatOptionalTime(next),
	}
	snapshot.LastSuccessAt = e.lastState.LastSuccessAt
	if ok && stateName == "online" && snapshot.LastSuccessAt == "" {
		snapshot.LastSuccessAt = now.Format(time.RFC3339Nano)
	}
	if e.portal != nil {
		snapshot.PortalBase = e.portal.BaseURL.String()
	}
	if e.service.Name != "" {
		snapshot.ServiceName = e.service.Name
		snapshot.ServiceDisplayName = e.service.DisplayName
	}
	for _, service := range e.services {
		snapshot.AvailableServices = append(snapshot.AvailableServices, state.Service{Name: service.Name, DisplayName: service.DisplayName, Default: service.Default})
	}
	e.lastState = snapshot
	_ = state.Write(e.cfg.StateFile, snapshot)
	if e.sink != nil {
		e.sink(event)
	}
	return event
}

func urlFromStringer(value fmt.Stringer) (*url.URL, error) {
	if value == nil {
		return nil, errors.New("missing URL")
	}
	return url.Parse(value.String())
}

func waitContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func formatOptionalTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func ReadStatus(path string) Event {
	snapshot, err := state.Load(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Event{SchemaVersion: OutputSchemaVersion, State: "unknown", Code: "state_not_found", Message: "state file does not exist", UpdatedAt: time.Now().UTC()}
		}
		return Event{SchemaVersion: OutputSchemaVersion, State: "unknown", Code: "state_invalid", Message: "state file could not be read", UpdatedAt: time.Now().UTC()}
	}
	return eventFromSnapshot(snapshot)
}
