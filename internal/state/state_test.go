package state

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

func TestSaveRequiresBothSyncs(t *testing.T) {
	for _, step := range []string{"reservation", "receipt"} {
		for _, fail := range []string{"file", "directory"} {
			for _, fault := range []error{syscall.EINVAL, syscall.EIO} {
				t.Run(step+"/"+fail+"/"+fault.Error(), func(t *testing.T) {
					path := filepath.Join(t.TempDir(), "state")
					old, next := State{Sequence: 41}, State{Sequence: 42}
					if step == "receipt" {
						old.Sequence = next.Sequence
						next.ContentSHA256 = strings.Repeat("a", 64)
					}
					if err := Save(path, old); err != nil {
						t.Fatal(err)
					}
					var calls []string
					err := save(path, next, func(f *os.File) error {
						info, err := f.Stat()
						if err != nil {
							t.Fatal(err)
						}
						kind := "file"
						if info.IsDir() {
							kind = "directory"
						}
						calls = append(calls, kind)
						if kind == fail {
							return &os.PathError{Op: "sync", Path: "BAIT", Err: fault}
						}
						return f.Sync()
					})
					if err == nil || err.Error() != "state_file: cannot update or lock state" {
						t.Fatal("sync failure lost or disclosed", err)
					}
					// After rename the new bytes are visible but not necessarily durable.
					want, order := old, "file"
					if fail == "directory" {
						want, order = next, "file,directory"
					}
					got, ok := Load(fsaccess.OS{}, path)
					if !ok || got != want || strings.Join(calls, ",") != order {
						t.Fatal("wrong state or sync order", got, calls)
					}
				})
			}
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

func TestLivepatchStatePreservesLegacyCounter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	hash := strings.Repeat("cd", 32)
	for _, suffix := range []string{"", `,"livepatch_sha256":false`, `,"livepatch_sha256":{}`, `,"livepatch_sha256":null`, `,"livepatch_sha256":"invalid"`, `,"livepatch_sha256":"` + strings.ToUpper(hash) + `"`} {
		legacy := `{"sequence":9876543210,"content_sha256":"` + hash + `","host_state_sha256":"` + hash + `"` + suffix + "}"
		if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
			t.Fatal(err)
		}
		s, ok := Load(fsaccess.OS{}, path)
		if !ok || s.Sequence != 9876543210 || s.LivepatchSHA256 != "" || s.ContentSHA256 != hash || s.HostStateSHA256 != hash {
			t.Fatal("counter or hashes lost", s)
		}
	}
	if err := Save(path, State{Sequence: 87, LivepatchSHA256: hash}); err != nil {
		t.Fatal(err)
	}
	if s, ok := Load(fsaccess.OS{}, path); !ok || s.LivepatchSHA256 != hash {
		t.Fatal("lost livepatch checksum")
	}
}

func TestCounterExhaustionAndGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	now := time.Unix(1_800_000_000, 0).UTC()
	s := State{Sequence: 1<<53 - 2, ObservationGeneration: "gen-1234567890abcdef", ObservedAt: now, ForceFull: true}
	if s.Reserve(path, now) != nil || s.Reserve(path, now) == nil {
		t.Fatal("counter overflow")
	}
	got, ok := Load(fsaccess.OS{}, path)
	if !ok || got != s || got.Sequence != 1<<53-1 {
		t.Fatal("lost generation or counter")
	}
}

func TestSelectionReceiptPreservesCounter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	hash := strings.Repeat("cd", 32)
	for _, field := range []string{"", `,"selection_sha256":false`, `,"selection_sha256":[]`, `,"selection_sha256":null`, `,"selection_sha256":"bad"`, `,"selection_sha256":"` + strings.ToUpper(hash) + `"`} {
		data := `{"sequence":9876543210,"content_sha256":"` + hash + `","livepatch_sha256":"` + hash + `"` + field + "}"
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		s, ok := Load(fsaccess.OS{}, path)
		if !ok || s.Sequence != 9876543210 || s.SelectionSHA256 != "" || s.LivepatchSHA256 != hash || s.ContentSHA256 != hash {
			t.Fatal("damaged optional receipt affected other state")
		}
	}
	s := State{Sequence: 87, SelectionSHA256: hash}
	if err := s.Reserve(path, time.Now()); err != nil {
		t.Fatal(err)
	}
	if loaded, ok := Load(fsaccess.OS{}, path); !ok || loaded != s || loaded.Sequence != 88 {
		t.Fatal("reservation lost selection receipt")
	}
}
