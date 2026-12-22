package app

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/observe"
)

func TestTwoSearchesWithDifferentMeasurementsHaveSameContentSHA256(t *testing.T) {
	h := buildDiscoveryHost(t)
	var first string
	for n := 1; n <= 2; n++ {
		run := newInvocation(h.Host, nil, "discover")
		if activate(run.env) != exitOK {
			t.Fatal(run.stderr)
		}
		file := filepath.Join(h.dir, "current", "observations.json")
		old, err := os.ReadFile(file)
		var o discover.Observations
		if err != nil || json.Unmarshal(old, &o) != nil || len(o.Targets) != 3 {
			t.Fatal("bad series")
		}
		o.Processes = &observe.Processes{Groups: []observe.Group{}, KernelThreads: 100 + n}
		o.Targets[0].Status = "partial"
		o.Targets[0].Skipped = n
		data, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		replaceSeries(t, h, old, data)
		out := newInvocation(h.Host, nil, "print", "--pretty")
		s := &session{env: out.env, guard: fsaccess.NewGuard(out.env.Files)}
		if err := s.load(h.ConfigPath); err != nil || s.foundErr != nil || s.found.Observations.Processes == nil || s.found.Observations.Processes.KernelThreads != 100+n {
			t.Fatal(err, s.foundErr)
		}
		what, _, _, err := s.collect()
		if s.foundErr != nil {
			t.Fatal(s.foundErr)
		}
		if err != nil || len(what.checksum) != 64 || bytes.Contains(what.targets, []byte(`"processes"`)) || bytes.Contains(what.document, []byte("kernel_threads")) {
			t.Fatal("bad inventory", err)
		}
		if n == 2 && what.checksum != first {
			t.Fatal("measurement changed inventory checksum")
		}
		first = what.checksum
	}
}

func TestConfiguredPrivatePackageThroughPrint(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		h := buildDiscoveryHost(t)
		h.Config["no_names"] = hidden
		h.WriteConfig(t)
		apps := h.Config["applications"].([]map[string]any)
		site := apps[0]["path"].(string)
		writeFile(t, filepath.Join(site, "composer.lock"), `{"packages":[{"name":"synthetic/privatebait","version":"4.6.43"},{"name":"synthetic/branchbait","version":"dev-branchbait"}],"packages-dev":[]}`)
		writeFile(t, filepath.Join(site, "package-lock.json"), `{"lockfileVersion":3,"packages":{"":{"dependencies":{"privatebaitnpm":"8.8.8"}},"node_modules/privatebaitnpm":{"version":"8.8.8"}}}`)
		writeFile(t, filepath.Join(apps[1]["path"].(string), "pnpm-lock.yaml"), strings.ReplaceAll(lockfile(t, "pnpm-lock.yaml"), "express-lite", "privatebaitpnpm"))
		run := newInvocation(h.Host, nil, "discover")
		if activate(run.env) != exitOK {
			t.Fatal(run.stderr)
		}
		out := newInvocation(h.Host, nil, "print", "--pretty")
		if Run(out.env) != exitOK {
			t.Fatal(out.stderr)
		}
		for _, token := range []string{"privatebait", "branchbait", "privatebaitnpm", "privatebaitpnpm", "sys_website_prod"} {
			if strings.Contains(out.stdout.String(), token) == hidden {
				t.Fatalf("hidden=%t token=%s: %s", hidden, token, out.stderr)
			}
		}
		if !strings.Contains(out.stdout.String(), "4.6.43") {
			t.Fatal("lost release", out.stderr)
		}
		if hidden {
			for _, path := range out.files.open {
				if strings.HasPrefix(path, site+"/") {
					t.Fatal("sender reread configured application")
				}
			}
			if err := os.WriteFile(filepath.Join(h.dir, "current", "inventory.json"), []byte("{}"), 0640); err != nil {
				t.Fatal(err)
			}
			failed := newInvocation(h.Host, nil, "print", "--pretty")
			if Run(failed.env) != exitOK || !strings.Contains(failed.stdout.String(), `"invalid"`) || strings.Contains(failed.stdout.String(), "privatebait") || strings.Contains(failed.stdout.String(), "4.6.43") {
				t.Fatal("failed search silently fell back", failed.stderr)
			}
		}
	}
}

func TestInventoryKeyOnlyInInventory(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		server := newReceiver(t, nil)
		h := measuredHost(t, server, hidden)
		preview := newInvocation(h.Host, nil, "print", "--pretty")
		if Run(preview.env) != exitOK {
			t.Fatal(preview.stderr)
		}
		var pair struct {
			Inventory    envelope
			Observations json.RawMessage
		}
		var manifest struct {
			KeyID string `json:"key_id"`
		}
		raw, err := os.ReadFile(filepath.Join(h.dir, "current", "applications.json"))
		if err != nil || json.Unmarshal(raw, &manifest) != nil || len(manifest.KeyID) != 64 ||
			json.Unmarshal(preview.stdout.Bytes(), &pair) != nil || pair.Inventory.Collector.KeyID != manifest.KeyID || len(pair.Observations) == 0 || bytes.Contains(pair.Observations, []byte("key_id")) {
			t.Fatal("inventory key in wrong envelope")
		}
	}
}
