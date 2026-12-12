package app

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

func mustRun(t *testing.T, host *testhost.Host, roots *x509.CertPool, want int) invocation {
	t.Helper()
	run := newInvocation(host, roots, "run")
	if code := Run(run.env); code != want {
		t.Fatalf("run ended with %d, expected %d: %s", code, want, run.stderr)
	}
	return run
}

func TestRunSendsSnapshotThenHeartbeat(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	host.WriteState(t, 411, "")

	mustRun(t, host, receiver.roots(), exitOK)
	mustRun(t, host, receiver.roots(), exitOK)

	requests := receiver.requests()
	if len(requests) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(requests))
	}
	first, second := requests[0], requests[1]
	if first.Path != "POST /v1/snapshots" || second.Path != "POST /v1/heartbeats" {
		t.Fatalf("requests: %s, %s", first.Path, second.Path)
	}
	if first.ContentType != "application/json" || first.UserAgent != "inventory-collector/0.1.0" {
		t.Errorf("headers: %q, %q", first.ContentType, first.UserAgent)
	}

	// The envelope the platform takes.
	var envelope struct {
		SchemaVersion   string `json:"schema_version"`
		Collector       struct{ Name, Version string }
		CollectedAt     string          `json:"collected_at"`
		Sequence        int64           `json:"sequence"`
		HostLabel       string          `json:"host_label"`
		ContentSHA256   string          `json:"content_sha256"`
		HostStateSHA256 string          `json:"host_state_sha256"`
		Targets         json.RawMessage `json:"targets"`
		BOM             json.RawMessage `json:"bom"`
		HostState       struct {
			RunningKernel  json.RawMessage `json:"running_kernel"`
			BootedAt       json.RawMessage `json:"booted_at"`
			RebootRequired json.RawMessage `json:"reboot_required"`
		} `json:"host_state"`
	}
	if err := json.Unmarshal(first.Body, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.SchemaVersion != "2" || envelope.Collector.Name != "inventory-collector" || envelope.Collector.Version != "0.1.0" ||
		envelope.CollectedAt != "2026-12-10T03:12:00Z" || envelope.Sequence != 412 || envelope.HostLabel != "web-01" {
		t.Errorf("envelope: %+v", envelope)
	}
	// The checksum is the SHA-256 of {"targets":…,"bom":…}, the members as sent, as
	// since 0.1.0: a platform that knows no "host_state" still accepts the body.
	// The state has a sum of its own, over kernel and restart as sent.
	hashed := `{"targets":` + string(envelope.Targets) + `,"bom":` + string(envelope.BOM) + `}`
	sum := sha256.Sum256([]byte(hashed))
	if hex.EncodeToString(sum[:]) != envelope.ContentSHA256 {
		t.Error("content_sha256 is not the checksum of targets and bom")
	}
	if !bytes.Contains(first.Body, []byte(hashed[1:len(hashed)-1])) {
		t.Error("targets and bom are not in the body as they were hashed")
	}
	stateHashed := `{"running_kernel":` + string(envelope.HostState.RunningKernel) + `,"reboot_required":` + string(envelope.HostState.RebootRequired) + `}`
	stateSum := sha256.Sum256([]byte(stateHashed))
	if hex.EncodeToString(stateSum[:]) != envelope.HostStateSHA256 || string(envelope.HostState.BootedAt) != `{"status":"read","value":"2025-12-10T01:32:00Z"}` {
		t.Errorf("host_state_sha256 is not the checksum of kernel and restart: %s", first.Body[:200])
	}
	if !bytes.Contains(first.Body, []byte(`"host_state":{"running_kernel":`+string(envelope.HostState.RunningKernel)+`,"booted_at":`)) {
		t.Error("the state of the host is not in the body as it was hashed")
	}

	// The heartbeat: same members, no inventory, the next counter.
	for _, member := range []string{"bom", "targets"} {
		if _, has := second.Envelope[member]; has {
			t.Errorf("the heartbeat carries %s", member)
		}
	}
	if second.Envelope["content_sha256"] != envelope.ContentSHA256 || second.Envelope["host_state_sha256"] != envelope.HostStateSHA256 ||
		sequenceOf(t, second) != 413 {
		t.Errorf("heartbeat: %s", second.Body)
	}
	if _, has := second.Envelope["host_state"]; has {
		t.Error("the heartbeat carries host_state")
	}
	if sequence, checksum := readState(t, host); sequence != 413 || checksum != envelope.ContentSHA256 {
		t.Errorf("state: %d %s", sequence, checksum)
	}

	// The log on the host: two lines per request, "sending" before it leaves and
	// the result after, without content.
	journal, err := os.ReadFile(host.LogFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(journal)), "\n")
	if len(lines) != 4 || !strings.Contains(lines[0], `"result":"sending"`) || !strings.Contains(lines[2], `"action":"heartbeat"`) {
		t.Fatalf("log: %s", journal)
	}
	var entry journalEntry
	if err := json.Unmarshal([]byte(lines[1]), &entry); err != nil {
		t.Fatal(err)
	}
	want := journalEntry{
		Time: "2026-12-10T03:12:00Z", Action: "snapshot", Sequence: 412, ContentSHA256: envelope.ContentSHA256,
		HostStateSHA256: envelope.HostStateSHA256,
		Target:          receiver.server.URL + "/v1/snapshots", Bytes: len(first.Body), Status: 202, Result: "accepted",
	}
	if entry != want {
		t.Errorf("log entry: %+v, expected %+v", entry, want)
	}
	if strings.Contains(string(journal), "symfony") {
		t.Error("the log contains content of the inventory")
	}
}

// The state of the host has a sum of its own.
// The start moves by a second from run to run (sysinfo counts whole seconds) and
// is no change; a restart, a restart that becomes due, and a state of 0.1.0
// without the sum are, and go out as a full inventory.
func TestRunTellsTheStateOfTheHostApart(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	runWith := func(uptime time.Duration) {
		t.Helper()
		run := newInvocation(host, receiver.roots(), "run")
		run.env.Uptime = func() (time.Duration, error) { return uptime, nil }
		if code := Run(run.env); code != exitOK {
			t.Fatalf("run ended with %d: %s", code, run.stderr)
		}
	}
	base := fixedNow.Sub(testBoot)
	runWith(base)
	runWith(base + time.Second) // the clock of sysinfo, no restart
	runWith(base - 40*time.Second)
	runWith(3 * time.Hour) // a restart: the start moved by a year
	if err := os.Remove(filepath.Join(host.Root, "run/reboot-required")); err != nil {
		t.Fatal(err)
	}
	runWith(3 * time.Hour) // the restart that was due happened: no longer reported
	// A state written by 0.1.0: the checksum, no sum of the state.
	_, checksum := readState(t, host)
	host.WriteState(t, 9_000_000_000, checksum)
	runWith(3 * time.Hour)

	var paths []string
	for _, request := range receiver.requests() {
		paths = append(paths, strings.TrimPrefix(request.Path, "POST /v1/"))
	}
	want := "snapshots heartbeats heartbeats snapshots snapshots snapshots"
	if strings.Join(paths, " ") != want {
		t.Fatalf("requests: %s, expected %s", strings.Join(paths, " "), want)
	}
	requests := receiver.requests()
	if requests[3].Envelope["content_sha256"] != requests[0].Envelope["content_sha256"] ||
		requests[4].Envelope["host_state_sha256"] == requests[3].Envelope["host_state_sha256"] {
		t.Error("a restart changes the state of the host, not the inventory; a cleared flag changes the sum of the state")
	}
}

// Since 0.3.0: on Debian a kernel update keeps the release and changes the build.
// A new build alone changes the sum of the state of the host, as a new release
// does: one full inventory, then heartbeats again; the content stays the same.
func TestRunSendsTheNewBuildOfTheKernelOnce(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	mustRun(t, host, receiver.roots(), exitOK)
	mustRun(t, host, receiver.roots(), exitOK)
	// The kernel writes the file anew at the start; here it is replaced (it is read-only).
	build := filepath.Join(host.Root, "run/inventory-collector/kernel-version")
	if err := os.Remove(build); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(build, []byte("#49-Ubuntu SMP PREEMPT_DYNAMIC Tue Oct 15 10:00:00 UTC 2024\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	mustRun(t, host, receiver.roots(), exitOK)
	mustRun(t, host, receiver.roots(), exitOK)

	requests := receiver.requests()
	var paths []string
	for _, request := range requests {
		paths = append(paths, strings.TrimPrefix(request.Path, "POST /v1/"))
	}
	if strings.Join(paths, " ") != "snapshots heartbeats snapshots heartbeats" {
		t.Fatalf("requests: %s", strings.Join(paths, " "))
	}
	if requests[2].Envelope["content_sha256"] != requests[0].Envelope["content_sha256"] ||
		requests[2].Envelope["host_state_sha256"] == requests[0].Envelope["host_state_sha256"] {
		t.Error("a new build changes the sum of the state of the host, not the content")
	}
	kernel := func(request request) map[string]any {
		state, _ := request.Envelope["host_state"].(map[string]any)
		running, _ := state["running_kernel"].(map[string]any)
		return running
	}
	if got := kernel(requests[0]); got["release"] != "6.8.0-45-generic" || got["version"] != "#47-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 21:40:26 UTC 2024" {
		t.Errorf("first: %v", got)
	}
	if got := kernel(requests[2]); got["release"] != "6.8.0-45-generic" || got["version"] != "#49-Ubuntu SMP PREEMPT_DYNAMIC Tue Oct 15 10:00:00 UTC 2024" {
		t.Errorf("after the update: %v", got)
	}
}

func TestRunSendsFullInventoryWhenSomethingChanged(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	mustRun(t, host, receiver.roots(), exitOK)

	status := filepath.Join(host.Root, "var/lib/dpkg/status")
	data, _ := os.ReadFile(status)
	changed := strings.Replace(string(data), "Version: 1.27.3-1~noble", "Version: 1.27.4-1~noble", 1)
	if err := os.WriteFile(status, []byte(changed), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRun(t, host, receiver.roots(), exitOK)

	requests := receiver.requests()
	if len(requests) != 2 || requests[1].Path != "POST /v1/snapshots" {
		t.Fatalf("expected a second full inventory, got %d requests", len(requests))
	}
	if requests[0].Envelope["content_sha256"] == requests[1].Envelope["content_sha256"] {
		t.Error("the checksum did not change with the inventory")
	}
}

// Without state the collector sends a full inventory; its counter comes from
// the clock and is therefore above every counter the host has used before.
func TestRunWithLostStateSendsFullInventory(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	mustRun(t, host, receiver.roots(), exitOK)
	mustRun(t, host, receiver.roots(), exitOK)
	if err := os.Remove(host.StateFile); err != nil {
		t.Fatal(err)
	}
	mustRun(t, host, receiver.roots(), exitOK)

	requests := receiver.requests()
	if len(requests) != 3 || requests[2].Path != "POST /v1/snapshots" {
		t.Fatalf("expected snapshot, heartbeat, snapshot; got %d requests", len(requests))
	}
	if first := sequenceOf(t, requests[0]); first != fixedNow.Unix() {
		t.Errorf("first counter %d, expected the clock %d", first, fixedNow.Unix())
	}
}

// A repeated request never carries a counter that was sent before, and the
// counter is on disk before the request leaves.
func TestRunRepeatsWithoutReusingACounter(t *testing.T) {
	var host *testhost.Host
	receiver := newReceiver(t, func(number int, r request, w http.ResponseWriter) {
		if onDisk, _ := readState(t, host); onDisk != sequenceOf(t, r) {
			t.Errorf("request %d carries counter %d, on disk is %d", number, sequenceOf(t, r), onDisk)
		}
		if number < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	host = testhost.Build(t, receiver.server.URL)
	host.WriteState(t, 100, "")
	run := mustRun(t, host, receiver.roots(), exitOK)

	requests := receiver.requests()
	if len(requests) != 3 {
		t.Fatalf("expected 3 requests, got %d", len(requests))
	}
	for index, want := range []int64{101, 102, 103} {
		if got := sequenceOf(t, requests[index]); got != want {
			t.Errorf("request %d: counter %d, expected %d", index+1, got, want)
		}
		if requests[index].Path != "POST /v1/snapshots" {
			t.Errorf("request %d: %s", index+1, requests[index].Path)
		}
	}
	if len(*run.sleeps) != 2 || (*run.sleeps)[0] != 5*time.Second || (*run.sleeps)[1] != 30*time.Second {
		t.Errorf("waits between attempts: %v", *run.sleeps)
	}
	if sequence, checksum := readState(t, host); sequence != 103 || checksum == "" {
		t.Errorf("state: %d %q", sequence, checksum)
	}
}

func TestRunGivesUpAfterThreeAttempts(t *testing.T) {
	receiver := newReceiver(t, func(_ int, _ request, w http.ResponseWriter) { w.WriteHeader(http.StatusBadGateway) })
	host := testhost.Build(t, receiver.server.URL)
	host.WriteState(t, 7, "")
	mustRun(t, host, receiver.roots(), exitFailed)
	if got := len(receiver.requests()); got != 3 {
		t.Fatalf("expected 3 attempts, got %d", got)
	}
	// Nothing was accepted: the next run sends the full inventory again.
	if sequence, checksum := readState(t, host); sequence != 10 || checksum != "" {
		t.Errorf("state: %d %q", sequence, checksum)
	}
}

func TestRunStatusCodes(t *testing.T) {
	for _, test := range []struct {
		name     string
		status   int
		requests int
		result   string
	}{
		{"unauthorized", 401, 1, "unauthorized"},
		{"forbidden", 403, 1, "unauthorized"},
		{"invalid", 422, 1, "rejected"},
		{"too large", 413, 1, "rejected"},
		{"not found", 404, 1, "rejected"},
		{"too many requests", 429, 3, "retry"},
		{"sequence", 409, 2, "sequence_rejected"},
	} {
		t.Run(test.name, func(t *testing.T) {
			receiver := newReceiver(t, func(_ int, _ request, w http.ResponseWriter) { w.WriteHeader(test.status) })
			host := testhost.Build(t, receiver.server.URL)
			mustRun(t, host, receiver.roots(), exitFailed)
			if got := len(receiver.requests()); got != test.requests {
				t.Errorf("expected %d requests, got %d", test.requests, got)
			}
			journal, _ := os.ReadFile(host.LogFile)
			if !strings.Contains(string(journal), `"result":"`+test.result+`"`) {
				t.Errorf("log: %s", journal)
			}
			if _, checksum := readState(t, host); checksum != "" {
				t.Error("a rejected inventory was remembered as sent")
			}
		})
	}
}

// 412 on a heartbeat: the platform does not know the checksum. The collector
// sends the full inventory right away.
func TestRunSendsFullInventoryWhenHeartbeatIsUnknown(t *testing.T) {
	receiver := newReceiver(t, func(_ int, r request, w http.ResponseWriter) {
		if r.Path == "POST /v1/heartbeats" {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	host := testhost.Build(t, receiver.server.URL)
	mustRun(t, host, receiver.roots(), exitOK)
	mustRun(t, host, receiver.roots(), exitOK)
	var paths []string
	for _, r := range receiver.requests() {
		paths = append(paths, r.Path)
	}
	if strings.Join(paths, ", ") != "POST /v1/snapshots, POST /v1/heartbeats, POST /v1/snapshots" {
		t.Errorf("requests: %v", paths)
	}
}

// 409: the platform has seen a higher counter than this host remembers (a
// restored state file). The collector continues from the clock.
func TestRunResynchronizesTheCounter(t *testing.T) {
	receiver := newReceiver(t, func(number int, _ request, w http.ResponseWriter) {
		if number == 1 {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	host := testhost.Build(t, receiver.server.URL)
	host.WriteState(t, 5, "")
	mustRun(t, host, receiver.roots(), exitOK)
	requests := receiver.requests()
	if len(requests) != 2 || sequenceOf(t, requests[0]) != 6 || sequenceOf(t, requests[1]) != fixedNow.Unix()+1 {
		t.Fatalf("counters: %d requests, %s", len(requests), requests[len(requests)-1].Body[:120])
	}
}

// No return channel: whatever the answer carries, the collector uses the
// status code and nothing else. Nothing on the host changes, nothing is run,
// no further request follows.
func TestRunIgnoresCommandsInTheAnswer(t *testing.T) {
	var host *testhost.Host
	receiver := newReceiver(t, func(_ int, _ request, w http.ResponseWriter) {
		planted := filepath.Join(filepath.Dir(host.StateFile), "planted")
		w.Header().Set("X-Collector-Command", "touch "+planted)
		w.Header().Set("X-Collector-Config", `{"platform_url":"https://elsewhere.example.test"}`)
		w.Header().Set("X-Collector-Update", "https://elsewhere.example.test/collector")
		w.Header().Set("Location", "https://elsewhere.example.test/v1/snapshots")
		w.Header().Set("Retry-After", "0")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"commands":["touch ` + planted + `"],"config":{"host_label":"taken-over"},` +
			`"update":{"url":"https://elsewhere.example.test/collector","sha256":"00"},"next_run_in_seconds":1,"sequence":1}`))
	})
	host = testhost.Build(t, receiver.server.URL)
	configBefore, _ := os.ReadFile(host.ConfigPath)
	mustRun(t, host, receiver.roots(), exitOK)

	if got := len(receiver.requests()); got != 1 {
		t.Errorf("expected exactly one request, got %d", got)
	}
	entries, err := os.ReadDir(filepath.Dir(host.StateFile))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if strings.Join(names, ",") != "collector.log,state.json,state.json.lock" {
		t.Errorf("files next to the state: %v", names)
	}
	if configAfter, _ := os.ReadFile(host.ConfigPath); !bytes.Equal(configBefore, configAfter) {
		t.Error("the configuration changed")
	}
	if sequence, _ := readState(t, host); sequence != fixedNow.Unix() {
		t.Errorf("the counter was taken from the answer: %d", sequence)
	}
	journal, _ := os.ReadFile(host.LogFile)
	if strings.Contains(string(journal), "elsewhere") || strings.Contains(string(journal), "touch") {
		t.Errorf("the log contains content of the answer: %s", journal)
	}
}

// A redirect is not followed, and the token does not reach the other host.
func TestRunDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer other.Close()
	for _, status := range []int{301, 302, 303, 307, 308} {
		receiver := newReceiver(t, func(_ int, _ request, w http.ResponseWriter) {
			w.Header().Set("Location", other.URL+"/v1/snapshots")
			w.WriteHeader(status)
		})
		host := testhost.Build(t, receiver.server.URL)
		roots := receiver.roots()
		roots.AddCert(other.Certificate())
		mustRun(t, host, roots, exitFailed)
		if got := len(receiver.requests()); got != 1 {
			t.Errorf("status %d: expected one request, got %d", status, got)
		}
		journal, _ := os.ReadFile(host.LogFile)
		if !strings.Contains(string(journal), `"result":"redirect_not_followed"`) {
			t.Errorf("status %d: log: %s", status, journal)
		}
	}
	if elsewhere.Load() != 0 {
		t.Errorf("the other host received %d requests", elsewhere.Load())
	}
}

func TestRunRejectsAnUntrustedCertificate(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	mustRun(t, host, x509.NewCertPool(), exitFailed)
	if got := len(receiver.requests()); got != 0 {
		t.Errorf("a request reached a receiver with an untrusted certificate: %d", got)
	}
	journal, _ := os.ReadFile(host.LogFile)
	if !strings.Contains(string(journal), `"result":"certificate_not_trusted"`) {
		t.Errorf("log: %s", journal)
	}
}

func TestRunTrustsTheConfiguredAuthorityOnly(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	authority := filepath.Join(filepath.Dir(host.ConfigPath), "platform-ca.crt")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: receiver.server.Certificate().Raw})
	if err := os.WriteFile(authority, block, 0o644); err != nil {
		t.Fatal(err)
	}
	host.Config["ca_file"] = authority
	host.WriteConfig(t)
	mustRun(t, host, x509.NewCertPool(), exitOK)
	if got := len(receiver.requests()); got != 1 {
		t.Errorf("expected one request, got %d", got)
	}
}

func TestRunSendsNothingWithoutTheLog(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	host.Config["log_file"] = filepath.Join(filepath.Dir(host.LogFile), "missing", "collector.log")
	host.WriteConfig(t)
	mustRun(t, host, receiver.roots(), exitFailed)
	if got := len(receiver.requests()); got != 0 {
		t.Errorf("a request was sent without a log: %d", got)
	}
}

func TestRunSendsNothingAboveTheSizeLimit(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	host.Config["max_body_bytes"] = 2048
	host.WriteConfig(t)
	mustRun(t, host, receiver.roots(), exitFailed)
	if got := len(receiver.requests()); got != 0 {
		t.Errorf("an oversized request was sent: %d", got)
	}
	journal, _ := os.ReadFile(host.LogFile)
	if !strings.Contains(string(journal), `"result":"not_sent_too_large"`) {
		t.Errorf("log: %s", journal)
	}
}

func TestRunRefusesToRunAsRoot(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	run := newInvocation(host, receiver.roots(), "run")
	run.env.UID = 0
	if code := Run(run.env); code != exitFailed || len(receiver.requests()) != 0 {
		t.Fatalf("run as root ended with %d and %d requests", code, len(receiver.requests()))
	}
}

func TestRunRefusesAConfigurationOthersCanChange(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	if err := os.Chmod(host.ConfigPath, 0o666); err != nil {
		t.Fatal(err)
	}
	run := mustRun(t, host, receiver.roots(), exitFailed)
	if !strings.Contains(run.stderr.String(), "must not be writable by group or others") || len(receiver.requests()) != 0 {
		t.Errorf("messages: %s", run.stderr)
	}

	// The same for a file that does not belong to the administrator.
	host = testhost.Build(t, receiver.server.URL)
	run = newInvocation(host, receiver.roots(), "run")
	run.env.AdminUID = uint32(os.Getuid()) + 1
	if code := Run(run.env); code != exitFailed || !strings.Contains(run.stderr.String(), "must belong to the administrator") {
		t.Errorf("ended with %d: %s", code, run.stderr)
	}
}

func TestSecondRunAtTheSameTimeIsRefused(t *testing.T) {
	var host *testhost.Host
	var inner int
	var receiver *receiver
	receiver = newReceiver(t, func(number int, _ request, w http.ResponseWriter) {
		if number == 1 {
			second := newInvocation(host, receiver.roots(), "run")
			inner = Run(second.env)
		}
		w.WriteHeader(http.StatusAccepted)
	})
	host = testhost.Build(t, receiver.server.URL)
	mustRun(t, host, receiver.roots(), exitOK)
	if inner != exitFailed || len(receiver.requests()) != 1 {
		t.Errorf("the second run ended with %d, %d requests", inner, len(receiver.requests()))
	}
}

func TestCheckConfig(t *testing.T) {
	host := testhost.Build(t, "https://ingest.example.test")
	run := newInvocation(host, nil, "check-config")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("check-config ended with %d: %s%s", code, run.stdout, run.stderr)
	}
	if strings.Contains(run.stdout.String(), "problem:") || !strings.Contains(run.stdout.String(), "application website (production, system sys_website_prod)") {
		t.Errorf("output: %s", run.stdout)
	}
	assertNoMarker(t, host, "the output of check-config", run.stdout.Bytes())

	if err := os.Remove(filepath.Join(host.Root, "srv/shop-frontend/pnpm-lock.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(host.TokenFile, 0o644); err != nil {
		t.Fatal(err)
	}
	run = newInvocation(host, nil, "check-config")
	if code := Run(run.env); code != exitFailed {
		t.Fatalf("check-config ended with %d", code)
	}
	for _, expected := range []string{"problem: token_file: must not be accessible to others", "problem: application shop-frontend"} {
		if !strings.Contains(run.stdout.String(), expected) {
			t.Errorf("output misses %q: %s", expected, run.stdout)
		}
	}

	host.Config["applications"] = []map[string]any{{"service": "Web Site", "environment": "prod", "kind": []string{"maven"}, "path": "relative", "system": ""}}
	host.Config["platform_url"] = "http://ingest.example.test"
	host.WriteConfig(t)
	run = newInvocation(host, nil, "check-config")
	if code := Run(run.env); code != exitFailed {
		t.Fatalf("check-config ended with %d", code)
	}
	for _, expected := range []string{"platform_url: must be an https address", "applications[0].service", "applications[0].environment", "applications[0].kind", "applications[0].path", "applications[0].system"} {
		if !strings.Contains(run.stdout.String(), expected) {
			t.Errorf("output misses %q: %s", expected, run.stdout)
		}
	}
}

// The form of `version` is a contract: install.sh takes the second field to refuse an older
// version than the installed one, and an unreadable answer stops it.
func TestVersionAndUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run(Env{Args: []string{"version"}, Stdout: &stdout, Stderr: &stderr, Version: "0.1.0"}); code != exitOK ||
		!regexp.MustCompile(`^inventory-collector 0\.1\.0 \(go[0-9.]+, [a-z0-9]+/[a-z0-9]+\)\n$`).MatchString(stdout.String()) {
		t.Errorf("version: %d %s", code, stdout.String())
	}
	for _, args := range [][]string{{}, {"update"}, {"exec", "sh"}, {"run", "extra"}, {"print", "--root", "/"}} {
		stdout.Reset()
		if code := Run(Env{Args: args, Stdout: &stdout, Stderr: &stderr}); code != exitUsage {
			t.Errorf("%v ended with %d", args, code)
		}
	}
}

// The line is in the log before the request leaves. A log
// that opens but takes no more lines (a full disk) stops the run before
// anything is sent.
func TestRunSendsNothingWhenTheLogCannotBeWritten(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("needs /dev/full, a device that opens and refuses every write")
	}
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	host.Config["log_file"] = "/dev/full"
	host.WriteConfig(t)
	run := mustRun(t, host, receiver.roots(), exitFailed)
	if got := len(receiver.requests()); got != 0 {
		t.Errorf("%d requests were sent although the log could not be written", got)
	}
	if !strings.Contains(run.stderr.String(), "nothing was sent") {
		t.Errorf("messages: %s", run.stderr)
	}
}

// ingest imitates the rule of the platform for the two requests: a heartbeat
// is accepted only if its checksum is the one of the inventory last accepted
// from this host; otherwise the answer is 412.
type ingest struct {
	lastAccepted string
	// dropAnswers: accept the next requests but let the answer get lost.
	dropAnswers int
}

func (i *ingest) respond(_ int, r request, w http.ResponseWriter) {
	checksum, _ := r.Envelope["content_sha256"].(string)
	if r.Path == "POST /v1/heartbeats" {
		if checksum != i.lastAccepted {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	i.lastAccepted = checksum
	if i.dropAnswers > 0 {
		i.dropAnswers--
		panic(http.ErrAbortHandler) // the connection ends without an answer
	}
	w.WriteHeader(http.StatusAccepted)
}

// The contract test for 412: inventory B arrives, its answer
// gets lost, the host goes back to state A. The collector remembers A and
// sends a heartbeat with A. "Known checksum" would accept it and leave B (the
// corrected version) valid although A (the vulnerable one) runs. 412 means
// "not the inventory last accepted from this host", and the collector then
// sends A in full.
func TestHeartbeatIsRejectedUnlessItMatchesTheLastAcceptedInventory(t *testing.T) {
	platform := &ingest{}
	receiver := newReceiver(t, platform.respond)
	host := testhost.Build(t, receiver.server.URL)
	status := filepath.Join(host.Root, "var/lib/dpkg/status")
	stateA, _ := os.ReadFile(status)
	stateB := strings.Replace(string(stateA), "Version: 1.27.3-1~noble", "Version: 1.27.4-1~noble", 1)

	mustRun(t, host, receiver.roots(), exitOK) // A is accepted
	checksumA := platform.lastAccepted

	if err := os.WriteFile(status, []byte(stateB), 0o644); err != nil {
		t.Fatal(err)
	}
	platform.dropAnswers = 3
	mustRun(t, host, receiver.roots(), exitFailed) // B arrives three times, no answer comes back
	checksumB := platform.lastAccepted
	if checksumB == checksumA {
		t.Fatal("the platform did not take inventory B")
	}
	if _, remembered := readState(t, host); remembered != checksumA {
		t.Fatal("the collector remembered an inventory whose acceptance it never saw")
	}

	if err := os.WriteFile(status, stateA, 0o644); err != nil { // the host is rolled back
		t.Fatal(err)
	}
	before := len(receiver.requests())
	mustRun(t, host, receiver.roots(), exitOK)
	var paths []string
	for _, r := range receiver.requests()[before:] {
		paths = append(paths, r.Path)
	}
	if strings.Join(paths, ", ") != "POST /v1/heartbeats, POST /v1/snapshots" {
		t.Errorf("requests after the rollback: %v", paths)
	}
	if platform.lastAccepted != checksumA {
		t.Error("the platform still holds inventory B although the host runs A")
	}
}

// The status of a target is part of what the checksum
// covers. A list that turns stale changes nothing in the components, but the
// platform must learn of it: the collector sends a full inventory, not a heartbeat.
func TestTargetThatIsNoLongerReadIsReportedWithAFullInventory(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	list := host.Config["container_list"].(string)
	clean := "web-1\tnginx:1.27\tsha256:" + strings.Repeat("0f1e", 16) + "\n"
	if err := os.WriteFile(list, []byte(clean), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRun(t, host, receiver.roots(), exitOK)
	mustRun(t, host, receiver.roots(), exitOK)

	old := fixedNow.Add(-48 * time.Hour)
	if err := os.Chtimes(list, old, old); err != nil {
		t.Fatal(err)
	}
	run := mustRun(t, host, receiver.roots(), exitOK)

	requests := receiver.requests()
	if len(requests) != 3 || requests[1].Path != "POST /v1/heartbeats" || requests[2].Path != "POST /v1/snapshots" {
		t.Fatalf("expected snapshot, heartbeat, snapshot; got %d requests", len(requests))
	}
	status := func(r request) string {
		for _, raw := range r.Envelope["targets"].([]any) {
			if target := raw.(map[string]any); target["id"] == "containers" {
				return target["status"].(string)
			}
		}
		return ""
	}
	if status(requests[0]) != "read" || status(requests[2]) != "stale" {
		t.Errorf("status of the container list: %s, then %s", status(requests[0]), status(requests[2]))
	}
	// The operator sees it on the host as well.
	if !strings.Contains(run.stderr.String(), "target containers was not read completely: stale") {
		t.Errorf("messages: %s", run.stderr)
	}
}

// The counter belongs to requests that are sent. The output
// of print carries none and reads no state, so a host whose output is fetched
// over SSH never shows the same counter twice or a counter nobody recorded.
func TestPrintCarriesNoCounter(t *testing.T) {
	host := testhost.Build(t, "https://ingest.example.test")
	host.WriteState(t, 411, "")
	run := newInvocation(host, nil, "print")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("print failed: %s", run.stderr)
	}
	var printed map[string]any
	if err := json.Unmarshal(run.stdout.Bytes(), &printed); err != nil {
		t.Fatal(err)
	}
	if _, has := printed["sequence"]; has {
		t.Errorf("the output of print carries a counter: %v", printed["sequence"])
	}
	for _, path := range run.files.open {
		if path == host.StateFile {
			t.Error("print read the state")
		}
	}
}

// Who may change the configuration is proven on the opened
// file and on every directory above it, not on the path alone.
func TestConfigurationIsCheckedOnTheOpenedFileAndItsAncestors(t *testing.T) {
	receiver := newReceiver(t, nil)

	// A directory further up that others can write to lets them replace everything below.
	host := testhost.Build(t, receiver.server.URL)
	outer := filepath.Dir(filepath.Dir(host.ConfigPath))
	if err := os.Chmod(outer, 0o777); err != nil {
		t.Fatal(err)
	}
	run := mustRun(t, host, receiver.roots(), exitFailed)
	if !strings.Contains(run.stderr.String(), outer+": must not be writable by group or others") {
		t.Errorf("messages: %s", run.stderr)
	}
	if err := os.Chmod(outer, 0o755); err != nil {
		t.Fatal(err)
	}

	// The path looks fine, but the file that is opened is another one: the
	// directory was exchanged between the check and the opening.
	host = testhost.Build(t, receiver.server.URL)
	foreign := filepath.Join(t.TempDir(), "config.json")
	data, _ := os.ReadFile(host.ConfigPath)
	if err := os.WriteFile(foreign, data, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(foreign, 0o666); err != nil {
		t.Fatal(err)
	}
	swapped := newInvocation(host, receiver.roots(), "run")
	swapped.env.Files = &swappingFS{recordingFS: swapped.files, from: host.ConfigPath, to: foreign}
	if code := Run(swapped.env); code != exitFailed || !strings.Contains(swapped.stderr.String(), "must not be writable by group or others") {
		t.Errorf("a configuration exchanged while opening was accepted (%d): %s", code, swapped.stderr)
	}
	if got := len(receiver.requests()); got != 0 {
		t.Errorf("%d requests were sent", got)
	}
}

// swappingFS answers questions about a path truthfully but opens another file
// in its place, as a directory exchanged at the right moment would.
type swappingFS struct {
	*recordingFS
	from, to string
}

func (s *swappingFS) Open(path string) (io.ReadCloser, error) {
	if path == s.from {
		path = s.to
	}
	return s.recordingFS.Open(path)
}
