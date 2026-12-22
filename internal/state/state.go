// Package state stores request reservations separately from inventory receipts.
package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

type State struct {
	Sequence      int64  `json:"sequence"`
	ContentSHA256 string `json:"content_sha256"`
	// HostStateSHA256 and BootedAt belong to the last accepted inventory as
	// well (since 0.2.0). A state of 0.1.0 has neither: the first run after the
	// update then sends a full inventory with the state of the host.
	HostStateSHA256 string `json:"host_state_sha256,omitempty"`
	LivepatchSHA256 string `json:"livepatch_sha256,omitempty"`
	BootedAt        string `json:"booted_at,omitempty"`
	// Only an accepted full inventory establishes the selection receipt.
	SelectionSHA256 string `json:"selection_sha256,omitempty"`
	// Reserve the measurement with its first counter. ForceFull also covers
	// a crash after a possible 412 but before recording the response.
	ObservationGeneration string    `json:"observation_generation,omitempty"`
	ObservedAt            time.Time `json:"observed_at,omitzero"`
	ForceFull             bool      `json:"force_full,omitempty"`
}

var checksumPattern = regexp.MustCompile(`^([0-9a-f]{64})?$`)

// Load returns false for missing and damaged files. The sender checks
// absence separately before allowing a fresh sequence.
func Load(files fsaccess.FS, path string) (State, bool) {
	data, err := fsaccess.ReadLimited(files, path, 4096)
	if err != nil {
		return State{}, false
	}
	var loaded State
	// A damaged optional comparison value must not rewind the sequence.
	wire := struct {
		*State
		Patch     json.RawMessage `json:"livepatch_sha256"`
		Selection json.RawMessage `json:"selection_sha256"`
	}{State: &loaded}
	if json.Unmarshal(data, &wire) != nil || loaded.Sequence < 1 || !checksumPattern.MatchString(loaded.ContentSHA256) ||
		!checksumPattern.MatchString(loaded.HostStateSHA256) {
		return State{}, false
	}
	if json.Unmarshal(wire.Patch, &loaded.LivepatchSHA256) != nil || !checksumPattern.MatchString(loaded.LivepatchSHA256) {
		loaded.LivepatchSHA256 = ""
	}
	if json.Unmarshal(wire.Selection, &loaded.SelectionSHA256) != nil || !checksumPattern.MatchString(loaded.SelectionSHA256) {
		loaded.SelectionSHA256 = ""
	}
	if _, err := time.Parse(time.RFC3339, loaded.BootedAt); err != nil {
		loaded.BootedAt = ""
	}
	return loaded, true
}

// Next returns the counter of the next request. It is never reused: every
// request, also a repeated one, gets its own. Only a missing file permits
// starting at the clock. It cannot prove the last reservation after damage.
func Next(current State, found bool, now time.Time) int64 {
	if !found {
		return now.Unix()
	}
	return current.Sequence + 1
}

// Reserve advances the shared counter before any network operation. Do not
// wrap around or send an integer that cannot be represented by the receiver.
func (s *State) Reserve(path string, now time.Time) error {
	next := Next(*s, s.Sequence != 0, now)
	if next <= s.Sequence || next > 1<<53-1 {
		return errors.New("state_file: counter exhausted")
	}
	s.Sequence = next
	return Save(path, *s)
}

// Save replaces the state file atomically.
func Save(path string, value State) error {
	return save(path, value, (*os.File).Sync)
}

func save(path string, value State, syncFile func(*os.File) error) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return errors.New("state_file: cannot update or lock state")
	}
	defer os.Remove(temporary.Name())
	if _, err = temporary.Write(append(data, '\n')); err == nil {
		err = syncFile(temporary)
	}
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temporary.Name(), path)
	}
	if err == nil {
		// Even EINVAL means the rename is not known to be durable. Neither
		// a reservation nor a receipt may succeed on that filesystem.
		err = syncDir(filepath.Dir(path), syncFile)
	}
	if err != nil {
		return errors.New("state_file: cannot update or lock state")
	}
	return nil
}

func syncDir(path string, syncFile func(*os.File) error) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	err = syncFile(dir)
	if closeErr := dir.Close(); err == nil {
		err = closeErr
	}
	return err
}

// Lock makes sure only one run works with the state at a time.
func Lock(path string) (unlock func(), err error) {
	file, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, errors.New("state_file: cannot update or lock state")
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, errors.New("state_file: another run is in progress")
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		file.Close()
	}, nil
}
