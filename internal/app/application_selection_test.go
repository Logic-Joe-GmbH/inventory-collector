package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/state"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
	"github.com/logic-joe-gmbh/inventory-collector/internal/transport"
)

func configuredSite(t *testing.T, hidden bool) *discoveryHost {
	t.Helper()
	h := testhost.Build(t, "https://ingest.example.test")
	// Keep just one configured location, with no incidental automatic finds.
	if err := os.Rename(filepath.Join(h.Root, "srv"), filepath.Join(h.Root, "unused")); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(filepath.Dir(h.ConfigPath), "discovery")
	if err := os.Mkdir(dir, 0750); err != nil {
		t.Fatal(err)
	}
	delete(h.Config, "container_list")
	delete(h.Config, "product_rules")
	h.Config["discovery_dir"] = dir
	h.Config["no_names"] = hidden
	site := filepath.Join(h.Root, "srv", "site")
	writeFile(t, filepath.Join(site, "composer.lock"), `{"packages":[{"name":"synthetic/privatebait","version":"4.6.43"}],"packages-dev":[]}`)
	h.Config["applications"] = []map[string]any{{
		"service": "manualtest", "environment": "production", "system": "sys_manual",
		"path": site, "kind": []string{"composer"},
	}}
	h.WriteState(t, 80, "")
	return &discoveryHost{Host: h, dir: dir}
}

func loadSelection(t *testing.T, h *discoveryHost, valid bool) *session {
	t.Helper()
	env := sshInvocation(h.Host, "run").env
	s := &session{env: env, guard: fsaccess.NewGuard(env.Files)}
	if err := s.load(h.ConfigPath); err != nil || (s.foundErr == nil) != valid {
		t.Fatal("unexpected generation decision", valid, err, s.foundErr)
	}
	return s
}

func TestApplicationScope(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		for _, tc := range []struct {
			name       string
			collect    []string
			off        bool
			configured bool
			automatic  bool
			cms        bool
		}{
			{"default", nil, true, true, false, true},
			{"both", []string{"applications", "cms"}, false, true, true, true},
			{"manual", []string{"applications"}, true, true, false, false},
			{"cms", []string{"cms"}, true, false, false, true},
			{"empty", []string{}, false, false, false, false},
		} {
			t.Run(fmt.Sprintf("%s/hidden=%t", tc.name, hidden), func(t *testing.T) {
				h := configuredSite(t, hidden)
				if tc.collect != nil {
					h.Config["collect"] = tc.collect
				}
				h.Config["discovery_off"] = tc.off
				h.WriteConfig(t)
				other := filepath.Join(h.Root, "srv", "other")
				writeFile(t, filepath.Join(other, "composer.lock"), `{"packages":[{"name":"synthetic/neighbor","version":"5.8.91"}],"packages-dev":[]}`)
				writeFile(t, filepath.Join(other, "wp-includes/version.php"), "<?php\n$wp_version = '7.2';\n")
				writeFile(t, filepath.Join(other, "wp-content/plugins/sample/sample.php"), pluginHeader("Plugin Name: Sample", "Version: 5.3.74"))
				scan := newInvocation(h.Host, nil, "discover")
				if activate(scan.env) != exitOK {
					t.Fatal("discovery")
				}
				preview := sshInvocation(h.Host, "print")
				targets := sshInventory(t, h.Host, preview)
				wire := preview.stdout.Bytes()
				var body envelope
				if json.Unmarshal(wire, &body) != nil || body.Collector.Collect == nil || *body.Collector.Collect == nil ||
					body.Collector.NoNames == nil || *body.Collector.NoNames != hidden || len(body.Collector.KeyID) != 64 {
					t.Fatal("missing explicit head")
				}
				want := tc.collect
				if want == nil {
					want = []string{"applications", "cms", "containers", "runtimes", "tools", "programs", "processes", "resources", "ports"}
				}
				if !slices.Equal(*body.Collector.Collect, want) || bytes.Contains(wire, []byte("configured_only")) {
					t.Fatal("wrong effective families or local flag on wire")
				}
				locks, cms := 0, 0
				for _, target := range targets {
					switch target.Kind {
					case detect.KindLockfile:
						locks++
					case detect.KindCMSExtensions:
						cms++
					}
				}
				wantLocks := 0
				if tc.configured {
					wantLocks++
				}
				if tc.automatic {
					wantLocks++
				}
				if locks != wantLocks {
					t.Fatal("unexpected lockfile targets", locks, wantLocks)
				}
				if bytes.Contains(wire, []byte("4.6.43")) != tc.configured || bytes.Contains(wire, []byte("5.8.91")) != tc.automatic ||
					(cms == 1) != tc.cms || bytes.Contains(body.BOM, []byte("5.3.74")) != tc.cms {
					t.Fatal("crossed a family boundary", locks, cms)
				}
				for _, name := range []string{"manualtest", "sys_manual", "privatebait"} {
					if (hidden || !tc.configured) && bytes.Contains(wire, []byte(name)) {
						t.Fatal("configured name escaped")
					}
				}
				for _, path := range append(scan.files.open, preview.files.open...) {
					if strings.HasSuffix(path, "/composer.lock") && (!tc.configured || !tc.automatic && strings.Contains(path, "/other/")) {
						t.Fatal("opened excluded lockfile")
					}
				}
			})
		}
	}
}

func TestApplicationScopeSwitch(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		h := configuredSite(t, hidden)
		h.Config["collect"] = []string{"applications"}
		h.WriteConfig(t)
		start := fixedNow.Add(-time.Minute)
		clockScan(t, h, start, fixedNow)
		s := loadSelection(t, h, true)
		first := deliverSelection(t, s, transport.PathSnapshots, 202)
		deliverSelection(t, s, transport.PathHeartbeats, 202)
		for _, off := range []bool{true, false} {
			h.Config["discovery_off"] = off
			h.WriteConfig(t)
			// A generation made with the opposite scope has the same list.
			loadSelection(t, h, false)
			clockScan(t, h, start, fixedNow)
			s = loadSelection(t, h, true)
			before, _ := state.Load(s.guard, h.StateFile)
			deliverSelection(t, s, transport.PathSnapshots, 503, 503, 503)
			failed, ok := state.Load(s.guard, h.StateFile)
			if !ok || !failed.ForceFull || failed.SelectionSHA256 != before.SelectionSHA256 {
				t.Fatal("unconfirmed switch replaced receipt")
			}
			next := deliverSelection(t, s, transport.PathSnapshots, 202)
			if !slices.Equal(*next.Collector.Collect, []string{"applications"}) || next.ContentSHA256 != first.ContentSHA256 ||
				next.HostStateSHA256 != first.HostStateSHA256 || !bytes.Equal(next.BOM, first.BOM) || !bytes.Equal(next.Targets, first.Targets) ||
				next.CollectedAt != start.Format(time.RFC3339) {
				t.Fatal("switch changed content or lost search start")
			}
			deliverSelection(t, s, transport.PathHeartbeats, 202)
		}
	}
}

func TestApplicationScopeGaps(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		h := configuredSite(t, hidden)
		h.Config["collect"] = []string{"applications"}
		h.Config["discovery_off"] = true
		h.WriteConfig(t)
		lock := filepath.Join(h.Root, "srv", "site", "composer.lock")
		if err := os.Rename(lock, lock+".missing"); err != nil {
			t.Fatal(err)
		}
		clockScan(t, h, fixedNow, fixedNow)
		gap := deliverSelection(t, loadSelection(t, h, true), transport.PathSnapshots, 202)
		if !slices.Equal(*gap.Collector.Collect, []string{"applications"}) || bytes.Contains(gap.BOM, []byte("4.6.43")) {
			t.Fatal("selection depended on lockfile success")
		}
		if err := os.Rename(lock+".missing", lock); err != nil {
			t.Fatal(err)
		}
		clockScan(t, h, fixedNow, fixedNow)
		recovered := deliverSelection(t, loadSelection(t, h, true), transport.PathSnapshots, 202)
		if !bytes.Contains(recovered.BOM, []byte("4.6.43")) {
			t.Fatal("did not recover configured application")
		}
		writeFile(t, filepath.Join(h.dir, "current", "inventory.json"), "{")
		bad := deliverSelection(t, loadSelection(t, h, false), transport.PathSnapshots, 202)
		if !slices.Equal(*bad.Collector.Collect, []string{"applications"}) || bad.Collector.KeyID != "" ||
			!bytes.Contains(bad.Targets, []byte(discover.CheckFailed)) || bytes.Contains(bad.BOM, []byte("4.6.43")) == hidden {
			t.Fatal("invalid generation changed permissions or bypassed protection")
		}
	}
}

func TestApplicationScopeObservations(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		h := configuredSite(t, hidden)
		want := []string{"applications", "processes", "resources", "ports"}
		h.Config["collect"], h.Config["discovery_off"] = want, true
		h.WriteConfig(t)
		clockScan(t, h, fixedNow, fixedNow)
		fillMeasurements(t, h, hidden)
		s := loadSelection(t, h, true)
		data, err := s.measurements(81)
		var sent observationEnvelope
		if !s.hasMeasurements() || err != nil || json.Unmarshal(data, &sent) != nil || !slices.Equal(sent.Collect, want) ||
			sent.Collector.NoNames == nil || *sent.Collector.NoNames != hidden || bytes.Contains(data, []byte("configured_only")) {
			t.Fatal("measurement scope differs from inventory")
		}
	}
}
