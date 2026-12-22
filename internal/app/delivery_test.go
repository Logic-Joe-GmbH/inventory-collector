package app

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/state"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
	"github.com/logic-joe-gmbh/inventory-collector/internal/transport"
)

// Run the installed sender path against a synthetic host. A read CMS target
// with no extensions has identical inventory bytes in both name modes.
func selectionSession(t *testing.T) *session {
	t.Helper()
	h := testhost.Build(t, "https://ingest.example.test")
	delete(h.Config, "applications")
	delete(h.Config, "container_list")
	h.WriteConfig(t)
	h.WriteState(t, 80, "")
	env := sshInvocation(h, "run").env
	s := &session{env: env, guard: fsaccess.NewGuard(env.Files)}
	if err := s.load(h.ConfigPath); err != nil {
		t.Fatal(err)
	}
	s.foundErr = nil
	s.found = discover.Found{Written: fixedNow, KeyID: strings.Repeat("a", 64), Document: bom.New(),
		Targets: []detect.Target{{ID: "cms:0123456789abcdef:drupal", Kind: detect.KindCMSExtensions, Status: "read", RefPrefix: "app:0123456789abcdef/cms/drupal/"}}}
	return s
}

// Reopen the durable state for every invocation and observe the reservation
// inside Post. No sender memory or network connection survives a call.
func deliverSelection(t *testing.T, s *session, path string, statuses ...int) envelope {
	t.Helper()
	what, _, _, err := s.collect()
	if err != nil {
		t.Fatal(err)
	}
	cur, ok := state.Load(s.guard, s.cfg.StateFile)
	if !ok {
		t.Fatal("missing counter")
	}
	d := delivery{session: s, current: cur, log: func(journalEntry) error { return nil }}
	var sent envelope
	calls := 0
	d.client = postFunc(func(_ context.Context, got string, body []byte) (int, error) {
		if got != path || calls >= len(statuses) {
			t.Fatalf("expected %s, got %s at attempt %d", path, got, calls+1)
		}
		calls++
		reserved, ok := state.Load(s.guard, s.cfg.StateFile)
		if !ok || reserved.Sequence != cur.Sequence+int64(calls) || json.Unmarshal(body, &sent) != nil || sent.Sequence != reserved.Sequence {
			t.Fatal("wrong reservation")
		}
		head := sent.Collector
		if head.Collect == nil || *head.Collect == nil || !slices.Equal(*head.Collect, s.cfg.EffectiveCollect()) ||
			head.NoNames == nil || *head.NoNames != s.cfg.NoNames || head.KeyID != s.found.KeyID {
			t.Fatal("missing or incorrect effective selection")
		}
		if bytes.Contains(body, []byte("selection_sha256")) || bytes.Contains(body, []byte("configured_only")) ||
			(len(sent.BOM) == 0) != (path == transport.PathHeartbeats) {
			t.Fatal("wrong wire projection")
		}
		return statuses[calls-1], nil
	})
	err = d.send(what)
	if calls != len(statuses) || (err == nil) != (statuses[len(statuses)-1] == 202) {
		t.Fatal("unexpected attempts or result", calls, err)
	}
	return sent
}

func TestSenderDefaultSelection(t *testing.T) {
	s := selectionSession(t)
	first := deliverSelection(t, s, transport.PathSnapshots, 202)
	want := []string{"applications", "cms", "containers", "runtimes", "tools", "programs", "processes", "resources", "ports"}
	if !slices.Equal(*first.Collector.Collect, want) || *first.Collector.NoNames {
		t.Fatal("wrong defaults")
	}
	deliverSelection(t, s, transport.PathHeartbeats, 202)
	slices.Reverse(want)
	s.cfg.Collect = want
	deliverSelection(t, s, transport.PathHeartbeats, 202)
	s.cfg.DiscoveryCMSOff = true
	s.found.Targets[0].Status = "not_collected"
	deliverSelection(t, s, transport.PathSnapshots, 202)
	s.cfg.Collect = slices.DeleteFunc(want, func(f string) bool { return f == "cms" })
	deliverSelection(t, s, transport.PathHeartbeats, 202)
	s.cfg.Collect = []string{}
	deliverSelection(t, s, transport.PathSnapshots, 202)
	deliverSelection(t, s, transport.PathHeartbeats, 202)
}

func TestSenderSelectionChanges(t *testing.T) {
	for _, change := range []string{"names", "families"} {
		t.Run(change, func(t *testing.T) {
			s := selectionSession(t)
			s.cfg.Collect = []string{"applications", "cms"}
			before := deliverSelection(t, s, transport.PathSnapshots, 202)
			if !bytes.Contains(before.Targets, []byte("cms:0123456789abcdef:drupal")) || bytes.Contains(before.BOM, []byte("extension-key")) {
				t.Fatal("expected an empty CMS target")
			}
			for _, changed := range []bool{true, false} {
				s.cfg.Collect = []string{"cms", "applications"}
				if change == "names" {
					s.cfg.NoNames = changed
				} else if changed {
					s.cfg.Collect = append(s.cfg.Collect, "tools")
				}
				for _, path := range []string{transport.PathSnapshots, transport.PathHeartbeats} {
					got := deliverSelection(t, s, path, 202)
					if got.ContentSHA256 != before.ContentSHA256 || got.HostStateSHA256 != before.HostStateSHA256 ||
						path == transport.PathSnapshots && (!bytes.Equal(got.Targets, before.Targets) || !bytes.Equal(got.BOM, before.BOM)) {
						t.Fatal("the measurement scope changed the content")
					}
				}
			}
		})
	}
}

func TestSenderSelectionRecovery(t *testing.T) {
	s := selectionSession(t)
	s.cfg.Collect = []string{"applications", "cms"}
	a := deliverSelection(t, s, transport.PathSnapshots, 202)
	// A receipt from before this change has all previous comparison values.
	cur, ok := state.Load(s.guard, s.cfg.StateFile)
	if !ok || state.Save(s.cfg.StateFile, state.State{Sequence: cur.Sequence, ContentSHA256: a.ContentSHA256,
		HostStateSHA256: a.HostStateSHA256, LivepatchSHA256: cur.LivepatchSHA256, BootedAt: cur.BootedAt}) != nil {
		t.Fatal("cannot simulate upgrade")
	}
	if next := deliverSelection(t, s, transport.PathSnapshots, 202); next.Sequence != a.Sequence+1 {
		t.Fatal("lost old counter")
	}
	deliverSelection(t, s, transport.PathHeartbeats, 202)
	s.cfg.NoNames = true
	deliverSelection(t, s, transport.PathSnapshots, 503, 503, 503)
	deliverSelection(t, s, transport.PathSnapshots, 503, 202)
	deliverSelection(t, s, transport.PathHeartbeats, 202)
	// The platform may have accepted the switch despite a lost response.
	// Even a switch back cannot safely rely on the previous receipt.
	s.cfg.NoNames = false
	deliverSelection(t, s, transport.PathSnapshots, 0, 0, 0)
	s.cfg.NoNames = true
	deliverSelection(t, s, transport.PathSnapshots, 202)
	deliverSelection(t, s, transport.PathHeartbeats, 202)
}
