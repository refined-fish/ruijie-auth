package state

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestWriteAtomicallyReplacesAndLoadsState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	first := Snapshot{OK: false, State: "offline", Code: "network_unavailable", UpdatedAt: time.Now().UTC()}
	if err := Write(path, first); err != nil {
		t.Fatal(err)
	}
	second := Snapshot{OK: true, State: "online", Code: "online", UpdatedAt: time.Now().UTC(), PortalBase: "http://192.0.2.10/eportal/"}
	if err := Write(path, second); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.OK || loaded.State != "online" || loaded.SchemaVersion != SchemaVersion {
		t.Fatalf("unexpected state: %#v", loaded)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("state permissions are %o", info.Mode().Perm())
		}
	}
}
