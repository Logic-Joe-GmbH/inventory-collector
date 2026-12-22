package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/state"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
	"github.com/logic-joe-gmbh/inventory-collector/internal/transport"
)

func TestProductRuleSelection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		collect    []string
		off        bool
		cmsOff     bool
		configured bool
		effective  string
	}{
		{name: "empty", collect: []string{}},
		{name: "empty-off", collect: []string{}, off: true},
		{name: "default", effective: "applications,cms,containers,runtimes,tools,programs,processes,resources,ports"},
		{name: "tools-off", collect: []string{"tools"}, off: true, effective: "tools"},
		{name: "effective-empty", collect: []string{"applications"}, off: true},
		{name: "configured", collect: []string{"applications"}, off: true, configured: true, effective: "applications"},
		{name: "cms-off", collect: []string{"cms"}, cmsOff: true, configured: true},
		{name: "both-off", collect: []string{"applications", "cms"}, off: true, cmsOff: true},
		{name: "cms-remains", collect: []string{"applications", "cms"}, off: true, effective: "cms"},
	} {
		wantRules := tc.effective != ""
		for _, hidden := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/hidden=%t", tc.name, hidden), func(t *testing.T) {
				h := testhost.Build(t, "https://ingest.example.test")
				if tc.configured {
					apps := h.Config["applications"].([]map[string]any)
					apps[0]["kind"] = []string{"composer"}
					h.Config["applications"] = apps[:1]
				} else {
					delete(h.Config, "applications")
				}
				delete(h.Config, "container_list")
				if tc.collect != nil {
					h.Config["collect"] = tc.collect
				}
				h.Config["discovery_off"], h.Config["no_names"] = tc.off, hidden
				h.Config["discovery_cms_off"] = tc.cmsOff
				h.Config["discovery_dir"] = t.TempDir() // No completed generation.
				program, dir := filepath.Join(h.Root, "syft"), filepath.Join(h.Root, "archives")
				h.Config["syft"] = map[string]any{
					"path": program, "sha256": strings.Repeat("0", 64),
					"targets": []map[string]string{{"path": dir}},
				}
				h.WriteConfig(t)
				h.WriteState(t, 80, "")

				check := sshInvocation(h, "check-config")
				files := &checkStatFS{recordingFS: check.files}
				check.env.Files = files
				if Run(check.env) != exitOK {
					t.Error("check-config failed")
				}
				run := sshInvocation(h, "run")
				s := &session{env: run.env, guard: fsaccess.NewGuard(run.env.Files)}
				if err := s.load(h.ConfigPath); err != nil {
					t.Fatal(err)
				}
				full := deliverSelection(t, s, transport.PathSnapshots, 202)
				preview := sshInvocation(h, "print")
				targets := sshInventory(t, h, preview)
				var printed envelope
				if json.Unmarshal(preview.stdout.Bytes(), &printed) != nil || !bytes.Equal(printed.Targets, full.Targets) ||
					!bytes.Equal(printed.BOM, full.BOM) || targets["discovery"].Status != detect.StatusInvalid ||
					targets["syft:0"].Status != detect.StatusUnsupported {
					t.Fatal("snapshot and SSH disagree or lost discovery or syft status")
				}
				for _, head := range []collectorInfo{full.Collector, printed.Collector} {
					if head.Collect == nil || *head.Collect == nil || strings.Join(*head.Collect, ",") != tc.effective ||
						head.NoNames == nil || *head.NoNames != hidden || head.KeyID != "" {
						t.Fatal("selection changed")
					}
				}
				saved, ok := state.Load(s.guard, h.StateFile)
				scope := fmt.Sprintf("%t:%s", hidden, tc.effective)
				if tc.configured && tc.off && tc.effective == "applications" {
					scope += ":configured"
				}
				if !ok || saved.SelectionSHA256 != bom.Checksum([]byte(scope)) {
					t.Fatal("selection receipt changed")
				}
				if len(s.cfg.ProductRules) != 4 || (len(s.cfg.Applications) != 0) != tc.configured ||
					(s.cfg.Collect == nil) != (tc.collect == nil) || !slices.Equal(s.cfg.Collect, tc.collect) {
					t.Fatal("original configuration changed")
				}
				rules := 0
				for _, target := range targets {
					if target.Kind == detect.KindProductRule {
						rules++
					}
				}
				t.Logf("effective=%v product_rules=%d", *printed.Collector.Collect, rules)
				if !wantRules && rules != 0 {
					t.Error("excluded product target")
				}
				for _, rule := range s.cfg.ProductRules {
					if slices.Contains(files.stats, rule.File) != wantRules || slices.Contains(files.open, rule.File) ||
						slices.Contains(run.files.open, rule.File) != wantRules || slices.Contains(preview.files.open, rule.File) != wantRules {
						t.Error("unexpected version file access")
					}
					if (targets["rule:"+rule.Name].Status == detect.StatusRead) != wantRules ||
						bytes.Contains(full.BOM, []byte("product:"+rule.Name)) != wantRules {
						t.Error("unexpected product target or component")
					}
					if !wantRules {
						if _, err := s.guard.Stat(rule.File); !errors.Is(err, fsaccess.ErrDenied) {
							t.Error("version file was allowlisted")
						}
						if bytes.Contains(preview.stdout.Bytes(), []byte(rule.Name)) || strings.Contains(check.stdout.String(), rule.Name) ||
							strings.Contains(check.stderr.String()+run.stderr.String()+preview.stderr.String(), rule.Name) ||
							strings.Contains(check.stdout.String(), "product_rules[") {
							t.Error("excluded rule in output")
						}
					}
				}
				for _, f := range []*recordingFS{check.files, run.files, preview.files} {
					if slices.Contains(f.open, program) || slices.Contains(f.open, dir) || slices.Contains(f.list, dir) {
						t.Error("accessed legacy syft input")
					}
				}
			})
		}
	}
}
