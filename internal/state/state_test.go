package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

func TestStateRoundTripAndCounter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	now := time.Unix(1_800_000_000, 0)

	current, found := Load(fsaccess.OS{}, path)
	if found || Next(current, found, now) != 1_800_000_000 {
		t.Errorf("without state the counter starts at the clock: %v %d", found, Next(current, found, now))
	}
	checksum := strings.Repeat("ab", 32)
	if err := Save(path, State{Sequence: 41, ContentSHA256: checksum}); err != nil {
		t.Fatal(err)
	}
	current, found = Load(fsaccess.OS{}, path)
	if !found || current.Sequence != 41 || current.ContentSHA256 != checksum || Next(current, found, now) != 42 {
		t.Errorf("loaded: %+v %v", current, found)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode of the state file: %o", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temporary files were left behind: %d entries", len(entries))
	}

	// A damaged or manipulated state counts as lost.
	for _, content := range []string{"", "{", `{"sequence":0}`, `{"sequence":-5,"content_sha256":""}`, `{"sequence":3,"content_sha256":"not a checksum"}`, strings.Repeat("x", 5000)} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, found := Load(fsaccess.OS{}, path); found {
			t.Errorf("accepted as state: %q", content)
		}
	}
}

func TestLockIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	unlock, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(path); err == nil {
		t.Error("a second lock was granted")
	}
	unlock()
	again, err := Lock(path)
	if err != nil {
		t.Fatalf("after unlocking: %v", err)
	}
	again()
}
