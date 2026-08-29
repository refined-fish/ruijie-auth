package app

import (
	"encoding/json"
	"io"
	"time"

	"github.com/refined-fish/ruijie-auth/internal/state"
)

const OutputSchemaVersion = 1

type Event struct {
	SchemaVersion       int       `json:"schema_version"`
	OK                  bool      `json:"ok"`
	State               string    `json:"state"`
	Code                string    `json:"code"`
	Retryable           bool      `json:"retryable"`
	InteractionRequired bool      `json:"interaction_required"`
	Message             string    `json:"message"`
	UpdatedAt           time.Time `json:"updated_at"`
	NextActionAt        string    `json:"next_action_at,omitempty"`
	Data                any       `json:"data,omitempty"`
}

func (e Event) ExitCode() int {
	if e.OK {
		return 0
	}
	switch e.Code {
	case "invalid_config":
		return 2
	case "network_unavailable", "restricted_network":
		return 3
	case "credentials_rejected", "service_rejected", "already_online", "kick_unsupported":
		return 4
	case "captcha_required", "interaction_required":
		return 5
	case "portal_unsupported", "portal_untrusted":
		return 6
	default:
		if e.InteractionRequired {
			return 5
		}
		return 7
	}
}

func WriteJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(value)
}

func eventFromSnapshot(snapshot state.Snapshot) Event {
	event := Event{
		SchemaVersion:       OutputSchemaVersion,
		OK:                  snapshot.OK,
		State:               snapshot.State,
		Code:                snapshot.Code,
		Retryable:           snapshot.Retryable,
		InteractionRequired: snapshot.InteractionRequired,
		Message:             snapshot.Message,
		UpdatedAt:           snapshot.UpdatedAt,
		NextActionAt:        snapshot.NextActionAt,
	}
	data := map[string]any{}
	if snapshot.LastSuccessAt != "" {
		data["last_success_at"] = snapshot.LastSuccessAt
	}
	if snapshot.PortalBase != "" {
		data["portal_base"] = snapshot.PortalBase
	}
	if snapshot.ServiceName != "" {
		data["service"] = state.Service{Name: snapshot.ServiceName, DisplayName: snapshot.ServiceDisplayName}
	}
	if len(snapshot.AvailableServices) > 0 {
		data["available_services"] = snapshot.AvailableServices
	}
	if len(data) > 0 {
		event.Data = data
	}
	return event
}
