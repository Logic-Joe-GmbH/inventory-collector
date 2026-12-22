package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
	"github.com/logic-joe-gmbh/inventory-collector/internal/state"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
	"github.com/logic-joe-gmbh/inventory-collector/internal/transport"
)

func clockScan(t *testing.T, h *discoveryHost, start, end time.Time) {
	t.Helper()
	scan := newInvocation(h.Host, nil, "discover")
	clock := start
	scan.env.Now = func() time.Time { return clock }
	probe := scan.env.Probe
	scan.env.Probe = func() discover.Proof {
		clock = end
		return probe()
	}
	if activate(scan.env) != exitOK {
		t.Fatal("discovery failed", scan.stderr)
	}
}

func clockList(t *testing.T, h *discoveryHost, started time.Time) {
	t.Helper()
	zero := 0
	addContainerTargetsAt(t, h, []detect.Target{{
		ID: "containers", Kind: detect.KindContainerList, Status: "read", Count: &zero,
		Generation: strings.Repeat("c", 32), Slots: &[]detect.ContainerSlot{}, Unassigned: &[]detect.Unassigned{},
	}}, started)
}

func TestSearchClockDelivery(t *testing.T) {
	server := newReceiver(t, func(n int, _ request, w http.ResponseWriter) {
		if n == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(202)
	})
	h := buildDiscoveryHostAt(t, server.server.URL)
	delete(h.Config, "container_list")
	h.Config["collect"] = []string{"containers", "processes", "resources", "ports"}
	h.WriteConfig(t)
	h.WriteState(t, 70, "")
	end := fixedNow
	start := end.Add(-6 * time.Minute)
	list := start.Add(-9*time.Minute + 900*time.Millisecond)
	clockScan(t, h, start, end)
	clockList(t, h, list)

	old, err := os.ReadFile(filepath.Join(h.dir, "current", "observations.json"))
	var obs discover.Observations
	if err != nil || json.Unmarshal(old, &obs) != nil || obs.Collected != end {
		t.Fatal("missing completion time")
	}
	obs.Values = sampleValues(false)
	for i := range obs.Targets {
		obs.Targets[i].Status = "read"
	}
	data, err := json.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	replaceSeries(t, h, old, data)

	clock := end.Add(13 * time.Minute)
	now := func() time.Time { return clock }
	plain := sshInvocation(h.Host, "print")
	plain.env.Now = now
	targets := sshInventory(t, h.Host, plain)
	var ssh envelope
	want := list.Format(time.RFC3339)
	if targets["containers"].Status != "read" || json.Unmarshal(plain.stdout.Bytes(), &ssh) != nil || ssh.CollectedAt != want {
		t.Fatal("SSH lost earliest list start", ssh.CollectedAt, targets["containers"].Status)
	}
	preview := newInvocation(h.Host, nil, "print", "--pretty")
	preview.env.Version, preview.env.Now = "0.6.0", now
	var pair map[string]map[string]any
	if Run(preview.env) != exitOK || json.Unmarshal(preview.stdout.Bytes(), &pair) != nil || len(server.requests()) != 0 ||
		pair["inventory"]["collected_at"] != want || pair["observations"]["collected_at"] != end.Format(time.RFC3339) {
		t.Fatal("preview mixed measurement times", preview.stderr)
	}
	send := newInvocation(h.Host, server.roots(), "run")
	send.env.Version, send.env.Now = "0.6.0", now
	send.env.Sleep = func(time.Duration) { clock = clock.Add(30 * time.Second) }
	if Run(send.env) != exitOK {
		t.Fatal("delivery failed", send.stderr)
	}
	got := server.requests()
	if len(got) != 3 || got[2].Path != "POST /v1/observations" || got[2].Envelope["collected_at"] != end.Format(time.RFC3339) {
		t.Fatal("wrong request count or observation time", len(got))
	}
	for i, r := range got {
		if sequenceOf(t, r) != int64(71+i) || bytes.Contains(r.Body, []byte("started_at")) || bytes.Contains(r.Body, []byte("container_source")) {
			t.Fatal("counter or local metadata on wire", i)
		}
		if i < 2 && (r.Path != "POST /v1/snapshots" || r.Envelope["collected_at"] != want ||
			r.Envelope["content_sha256"] != pair["inventory"]["content_sha256"]) {
			t.Fatal("snapshot retimed on delivery", i, r.Envelope["collected_at"])
		}
	}
}

func TestSearchClockHeartbeatFallback(t *testing.T) {
	h := measuredHost(t, newReceiver(t, nil), false)
	s, what := verified(t, h)
	cur, _ := state.Load(s.guard, h.StateFile)
	cur.ContentSHA256, cur.HostStateSHA256 = what.checksum, what.hostStateChecksum
	cur.SelectionSHA256, cur.LivepatchSHA256 = what.selectionChecksum(), what.livepatchChecksum
	cur.BootedAt, cur.ForceFull = what.bootedAt, false
	cur.ObservationGeneration = s.found.Observations.Generation
	d := delivery{session: s, current: cur, log: func(journalEntry) error { return nil }}
	now := fixedNow.Add(9 * time.Minute)
	s.env.Now = func() time.Time { return now }
	calls := 0
	d.client = postFunc(func(_ context.Context, path string, body []byte) (int, error) {
		calls++
		var got envelope
		if json.Unmarshal(body, &got) != nil || got.ContentSHA256 != what.checksum {
			t.Fatal("changed content")
		}
		if calls == 1 {
			if path != transport.PathHeartbeats || got.CollectedAt != now.Format(time.RFC3339) || len(got.BOM) != 0 {
				t.Fatal("heartbeat must use send time")
			}
			now = now.Add(time.Minute)
			return 412, nil
		}
		if path != transport.PathSnapshots || got.CollectedAt != fixedNow.Format(time.RFC3339) {
			t.Fatal("heartbeat refreshed old snapshot")
		}
		return 202, nil
	})
	if err := d.send(what); err != nil || calls != 2 {
		t.Fatal("fallback", calls, err)
	}
}

func TestSearchClockDirectAndSwitch(t *testing.T) {
	direct := testhost.Build(t, "https://ingest.example.test")
	plain := sshInvocation(direct, "print")
	clock := fixedNow
	plain.env.Now = func() time.Time { return clock }
	plain.env.Livepatch = func() ([]detect.Livepatch, string) {
		clock = clock.Add(time.Minute)
		return nil, "unsupported"
	}
	sshInventory(t, direct, plain)
	var body envelope
	if json.Unmarshal(plain.stdout.Bytes(), &body) != nil || body.CollectedAt != fixedNow.Format(time.RFC3339) {
		t.Fatal("direct start lost")
	}

	h := buildDiscoveryHost(t)
	delete(h.Config, "container_list")
	h.WriteConfig(t)
	start := fixedNow.Add(-4 * time.Minute)
	clockScan(t, h, start, fixedNow)
	for _, mode := range []string{"first", "switch", "fresh"} {
		inv := sshInvocation(h.Host, "print")
		inv.env.Now = func() time.Time { return clock }
		want := start
		if mode == "switch" {
			want = clock
			inv.env.Livepatch = func() ([]detect.Livepatch, string) {
				clock = clock.Add(time.Minute)
				start = clock
				clockScan(t, h, start, start.Add(time.Minute))
				clock = clock.Add(2 * time.Minute)
				return nil, "unsupported"
			}
		}
		targets := sshInventory(t, h.Host, inv)
		if json.Unmarshal(inv.stdout.Bytes(), &body) != nil || body.CollectedAt != want.Format(time.RFC3339) ||
			(targets["discovery"].Status == "stale") != (mode == "switch") {
			t.Fatal("search switch", mode, body.CollectedAt, targets["discovery"].Status)
		}
	}
}

func TestSearchClockConflicts(t *testing.T) {
	for _, mode := range []string{"missing", "future", "expired", "reversed"} {
		t.Run(mode, func(t *testing.T) {
			h := buildDiscoveryHost(t)
			delete(h.Config, "container_list")
			h.WriteConfig(t)
			clockScan(t, h, fixedNow.Add(-time.Minute), fixedNow)
			now, want := fixedNow, "invalid"
			switch mode {
			case "missing":
				clockList(t, h, time.Time{})
			case "future":
				clockList(t, h, fixedNow.Add(time.Nanosecond))
			case "expired":
				now, want = fixedNow.Add(15*time.Minute+time.Nanosecond), "stale"
			case "reversed":
				now = fixedNow.Add(-time.Nanosecond)
			}
			inv := sshInvocation(h.Host, "print")
			inv.env.Now = func() time.Time { return now }
			targets := sshInventory(t, h.Host, inv)
			var body envelope
			if targets["discovery"].Status != want || targets["containers"].Status != "not_collected" ||
				json.Unmarshal(inv.stdout.Bytes(), &body) != nil || body.CollectedAt != now.Format(time.RFC3339) {
				t.Fatal("unverified measurements survived", targets["discovery"].Status)
			}
		})
	}
}
