package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"time"
)

const (
	filename  = "containers.v2.json"
	fileLimit = 2 << 20
)

type snapshot struct {
	Version     int        `json:"version"`
	Generation  string     `json:"generation"`
	CollectedAt string     `json:"collected_at"`
	StartedAt   string     `json:"started_at,omitempty"`
	Status      string     `json:"status"`
	Error       string     `json:"error,omitempty"`
	Count       int        `json:"count"`
	Instances   []instance `json:"instances"`
}

func publish(dir *os.Root, s snapshot) bool {
	data, err := json.Marshal(s)
	if err != nil || len(data) > fileLimit {
		return false
	}
	tmp := "." + s.Generation
	f, err := dir.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0640)
	if err != nil {
		return false
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil || dir.Rename(tmp, filename) != nil {
		dir.Remove(tmp)
		return false
	}
	return true
}

var temporary = regexp.MustCompile(`^\.[0-9a-f]{32}$`)

// systemd serializes activations. Leave symlinks, directories and all
// unrelated entries alone, even when a previous run was interrupted.
func cleanTemps(dir *os.Root) {
	f, err := dir.Open(".")
	if err != nil {
		return
	}
	defer f.Close()
	for {
		entries, err := f.ReadDir(128)
		for _, entry := range entries {
			if temporary.MatchString(entry.Name()) && entry.Type().IsRegular() {
				dir.Remove(entry.Name())
			}
		}
		if err != nil {
			return
		}
	}
}

func run(dir *os.Root, d *docker) string {
	var nonce [16]byte
	rand.Read(nonce[:])
	return runGeneration(dir, d, hex.EncodeToString(nonce[:]))
}

func runGeneration(dir *os.Root, d *docker, generation string) string {
	s := snapshot{Version: 2, Generation: generation, Status: "partial", Error: "incomplete", Instances: []instance{}}
	now := func() string { return time.Now().UTC().Format(time.RFC3339Nano) }
	// Invalidate the previous success even if killed during either fetch.
	started := now()
	s.CollectedAt = started
	if !publish(dir, s) {
		dir.Remove(filename)
		return "write_failed"
	}
	cleanTemps(dir)
	rows, code := d.collect()
	s.CollectedAt = now()
	if d.ctx.Err() != nil {
		code = "timeout"
	}
	if code == "" {
		complete := s
		complete.StartedAt = started
		complete.Status, complete.Error = "complete", ""
		complete.Count, complete.Instances = len(rows), rows
		if publish(dir, complete) {
			return ""
		}
		code = "output_failed"
	}
	s.Error = code
	if !publish(dir, s) {
		return "write_failed"
	}
	return code
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	dir, err := os.OpenRoot("/var/lib/inventory-collector-containers")
	code := "directory_failed"
	if err == nil {
		transport := &http.Transport{DialContext: socket, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10}
		code = run(dir, &docker{ctx, transport, totalLimit, make(map[string]labels), localHomes()})
		dir.Close()
	}
	cancel()
	if code != "" {
		os.Stderr.WriteString(code + "\n")
		os.Exit(1)
	}
}
