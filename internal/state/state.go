// Package state keeps the only two things the collector remembers between
// runs: the last counter and the checksum of the last accepted inventory.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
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
	BootedAt        string `json:"booted_at,omitempty"`
}

var checksumPattern = regexp.MustCompile(`^([0-9a-f]{64})?$`)

// Load reads the state. A missing or damaged file is not an error: the
// collector then sends a full inventory with a counter derived from the clock.
func Load(files fsaccess.FS, path string) (State, bool) {
	data, err := fsaccess.ReadLimited(files, path, 4096)
	if err != nil {
		return State{}, false
	}
	var loaded State
	if json.Unmarshal(data, &loaded) != nil || loaded.Sequence < 1 || !checksumPattern.MatchString(loaded.ContentSHA256) ||
		!checksumPattern.MatchString(loaded.HostStateSHA256) {
		return State{}, false
	}
	if _, err := time.Parse(time.RFC3339, loaded.BootedAt); err != nil {
		loaded.BootedAt = ""
	}
	return loaded, true
}

// Next returns the counter of the next request. It is never reused: every
// request, also a repeated one, gets its own. Without state the counter starts
// at the current time in seconds, which is above everything an earlier state
// on this host has reached, so the platform does not reject it as old.
func Next(current State, found bool, now time.Time) int64 {
	if !found {
		return now.Unix()
	}
	return current.Sequence + 1
}

// Save replaces the state file atomically.
func Save(path string, value State) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return fmt.Errorf("state_file: %w", err)
	}
	defer os.Remove(temporary.Name())
	if _, err = temporary.Write(append(data, '\n')); err == nil {
		err = temporary.Sync()
	}
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temporary.Name(), path)
	}
	if err == nil {
		// The new name is only durable once the directory is: without this an old
		// state, with an old checksum, could come back after a power failure.
		err = syncDir(filepath.Dir(path))
	}
	if err != nil {
		return fmt.Errorf("state_file: %w", err)
	}
	return nil
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) {
		return err
	}
	return nil
}

// Lock makes sure only one run works with the state at a time.
func Lock(path string) (unlock func(), err error) {
	file, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("state_file: %w", err)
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
