package app

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
)

// journalEntry is one line of the log on the host: when, which action and with
// which result. Every request has two lines: "sending" before it leaves, the
// result after. It never contains the inventory itself or the host token.
type journalEntry struct {
	Time          string `json:"time"`
	Action        string `json:"action"`
	Sequence      int64  `json:"sequence"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	// HostStateSHA256: the sum of the state of the host (since 0.2.0).
	HostStateSHA256 string `json:"host_state_sha256,omitempty"`
	Request         int    `json:"request"`
	Retry           int    `json:"retry"`
	Bytes           int    `json:"bytes"`
	Status          int    `json:"status"`
	Result          string `json:"result"`
}

type journal struct {
	file   *os.File
	stderr io.Writer
}

func openJournal(path string, stderr io.Writer) (*journal, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, errors.New("log_file: cannot open")
	}
	return &journal{file: file, stderr: stderr}, nil
}

func (j *journal) write(entry journalEntry) error {
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	// Also to standard error, where the service manager of the host records it.
	_, _ = j.stderr.Write(line)
	if _, err := j.file.Write(line); err != nil {
		return errors.New("log_file: the entry could not be written")
	}
	// On disk before the caller goes on; a device that takes no sync (a pipe) is fine.
	if err := j.file.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return errors.New("log_file: the entry could not be written")
	}
	return nil
}

func (j *journal) close() { j.file.Close() }
