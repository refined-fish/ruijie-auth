package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const SchemaVersion = 1

type Snapshot struct {
	SchemaVersion       int       `json:"schema_version"`
	OK                  bool      `json:"ok"`
	State               string    `json:"state"`
	Code                string    `json:"code"`
	Retryable           bool      `json:"retryable"`
	InteractionRequired bool      `json:"interaction_required"`
	Message             string    `json:"message"`
	UpdatedAt           time.Time `json:"updated_at"`
	LastSuccessAt       string    `json:"last_success_at,omitempty"`
	NextActionAt        string    `json:"next_action_at,omitempty"`
	PortalBase          string    `json:"portal_base,omitempty"`
	ServiceName         string    `json:"service_name,omitempty"`
	ServiceDisplayName  string    `json:"service_display_name,omitempty"`
	AvailableServices   []Service `json:"available_services,omitempty"`
}

type Service struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Default     bool   `json:"default"`
}

func Load(path string) (Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Snapshot{}, err
	}
	if len(data) > 1<<20 {
		return Snapshot{}, errors.New("state file is too large")
	}
	var snapshot Snapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return Snapshot{}, fmt.Errorf("decode state: %w", err)
	}
	if snapshot.SchemaVersion != SchemaVersion {
		return Snapshot{}, fmt.Errorf("unsupported state schema_version %d", snapshot.SchemaVersion)
	}
	return snapshot, nil
}

func Write(path string, snapshot Snapshot) error {
	snapshot.SchemaVersion = SchemaVersion
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".ruijie-auth-state-*")
	if err != nil {
		return fmt.Errorf("create temporary state: %w", err)
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := temporary.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		_ = os.Remove(path)
	}
	if err := os.Rename(temporaryName, path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	return nil
}
