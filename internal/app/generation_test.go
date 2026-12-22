package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/state"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

func TestBothInvocationsCheckBeforeAnyRead(t *testing.T) {
	old := time.Local
	defer func() { time.Local = old }()
	host := buildDiscoveryHost(t)
	for _, args := range [][]string{{"discover"}, {"discover", "--retry-if-changed"}} {
		time.Local = time.FixedZone("local", 3600)
		run := newInvocation(host.Host, nil, args...)
		run.env.Probe = func() discover.Proof {
			if time.Local != time.UTC || len(run.files.open) > 0 {
				t.Fatal("late check")
			}
			return discover.Proof{Reason: discover.CheckFailed}
		}
		if Run(run.env) != exitFailed || len(run.files.open) > 0 || len(run.files.list) > 0 || !strings.Contains(run.stderr.String(), discover.CheckFailed) {
			t.Fatal(args, run.stderr)
		}
	}
}
func TestNameBaitThroughPrintAndRun(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		receiver := newReceiver(t, nil)
		h := buildDiscoveryHostAt(t, receiver.server.URL)
		h.Config["no_names"] = hidden
		h.WriteConfig(t)
		run := newInvocation(h.Host, nil, "discover")
		run.env.Probe = func() discover.Proof {
			return discover.Proof{SafeOutput: true, Accounts: fsaccess.Accounts{UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Homes: []string{"/srv/blog"}}}
		}
		if activate(run.env) != exitOK {
			t.Fatal(run.stderr)
		}
		out := newInvocation(h.Host, nil, "print")
		if Run(out.env) != exitOK {
			t.Fatal(out.stderr)
		}
		send := newInvocation(h.Host, receiver.roots(), "run")
		if Run(send.env) != exitOK {
			t.Fatal(send.stderr)
		}
		if len(receiver.requests()) != 1 {
			t.Fatal("no snapshot")
		}
		all := [][]byte{run.stdout.Bytes(), run.stderr.Bytes(), out.stdout.Bytes(), out.stderr.Bytes(), send.stderr.Bytes(), receiver.requests()[0].Body}
		var manifest struct {
			KeyID string `json:"key_id"`
		}
		for _, name := range []string{"applications.json", "inventory.json", "observations.json", "summary.txt"} {
			b, err := os.ReadFile(filepath.Join(h.dir, "current", name))
			if err != nil {
				t.Fatal(err)
			}
			if name == "applications.json" && json.Unmarshal(b, &manifest) != nil {
				t.Fatal("bad manifest")
			}
			all = append(all, b)
		}
		if hidden {
			salt, err := os.ReadFile(filepath.Join(h.dir, "salt"))
			if err != nil {
				t.Fatal(err)
			}
			names, err := (&config.Config{NoNames: true}).Names(salt, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(manifest.KeyID) != 64 || manifest.KeyID != names.KeyID() {
				t.Fatal("wrong key source")
			}
			for _, raw := range [][]byte{out.stdout.Bytes(), receiver.requests()[0].Body} {
				var sent envelope
				if json.Unmarshal(raw, &sent) != nil || sent.Collector.KeyID != manifest.KeyID {
					t.Fatal("missing key source")
				}
			}
		}
		for _, data := range all {
			assertNoMarker(t, h.Host, "name chain", data)
			if bytes.Contains(data, []byte(`"worker"`)) || bytes.Contains(data, []byte(`"blog"`)) || hidden && bytes.Contains(data, []byte(`"portal"`)) {
				t.Fatal("local label leaked")
			}
		}
		if !bytes.Contains(out.stdout.Bytes(), []byte("secmon:discovered")) || !bytes.Contains(receiver.requests()[0].Body, []byte("secmon:discovered")) {
			t.Fatal("empty chain")
		}
	}
}

func TestNoRetryReadsOnlyTheMarkerAfterProof(t *testing.T) {
	h := buildDiscoveryHost(t)
	first := newInvocation(h.Host, nil, "discover")
	if Run(first.env) != exitOK {
		t.Fatal(first.stderr)
	}
	next := newInvocation(h.Host, nil, "discover", "--retry-if-changed")
	if Run(next.env) != exitOK || len(next.files.open) != 0 || len(next.files.list) != 0 {
		t.Fatal(next.stderr, next.files.open, next.files.list)
	}
}

func TestLivepatchFullOnlyAfterChangeAndAccepted(t *testing.T) {
	receiver := newReceiver(t, func(n int, _ request, w http.ResponseWriter) {
		if n == 5 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	host := testhost.Build(t, receiver.server.URL)
	patches := []detect.Livepatch{}
	status := detect.StatusRead
	probe := func() ([]detect.Livepatch, string) { return patches, status }
	send := func(want int) state.State {
		t.Helper()
		inv := newInvocation(host, receiver.roots(), "run")
		inv.env.Livepatch = probe
		if code := Run(inv.env); code != want {
			t.Fatal(code, inv.stderr)
		}
		s, ok := state.Load(fsaccess.OS{}, host.StateFile)
		if !ok {
			t.Fatal("state")
		}
		return s
	}
	p := newInvocation(host, nil, "print")
	p.env.Livepatch = probe
	if Run(p.env) != exitOK || !strings.Contains(p.stdout.String(), `"livepatch":[]`) {
		t.Fatal("empty list not reported", p.stderr)
	}
	empty := send(exitOK)
	send(exitOK)
	patches = []detect.Livepatch{{Name: "patch_1", Enabled: true}}
	enabled := send(exitOK)
	send(exitOK)
	patches[0].Enabled = false
	rejected := send(exitFailed)
	accepted := send(exitOK)
	if empty.LivepatchSHA256 == "" || empty.LivepatchSHA256 == enabled.LivepatchSHA256 || rejected.LivepatchSHA256 != enabled.LivepatchSHA256 || accepted.LivepatchSHA256 == rejected.LivepatchSHA256 {
		t.Fatal("unconfirmed state")
	}
	accepted = send(exitOK)
	accepted.LivepatchSHA256 = ""
	if err := state.Save(host.StateFile, accepted); err != nil {
		t.Fatal(err)
	}
	send(exitOK)
	send(exitOK)
	var paths []string
	for _, req := range receiver.requests() {
		if req.Envelope["host_state_sha256"] != empty.HostStateSHA256 {
			t.Fatal("changed kernel checksum")
		}
		paths = append(paths, strings.TrimPrefix(req.Path, "POST /v1/"))
	}
	if strings.Join(paths, " ") != "snapshots heartbeats snapshots heartbeats snapshots snapshots heartbeats snapshots heartbeats" {
		t.Fatal(paths)
	}
	status = detect.StatusUnreadable
	p = newInvocation(host, nil, "print")
	p.env.Livepatch = probe
	if Run(p.env) != exitOK || strings.Contains(p.stdout.String(), `"livepatch":`) || !strings.Contains(p.stderr.String(), "livepatch: unreadable") {
		t.Fatal("livepatch gap", p.stderr)
	}
}
