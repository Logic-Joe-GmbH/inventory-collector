package app

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

func TestJSMixedInventory(t *testing.T) {
	for _, mode := range []string{"ssh", "missing", "stale", "fresh", "excluded"} {
		t.Run(mode, func(t *testing.T) {
			for _, hidden := range []bool{false, true} {
				var host *testhost.Host
				var h *discoveryHost
				if mode == "ssh" {
					host = testhost.Build(t, "https://ingest.example.test")
				} else {
					h = buildDiscoveryHost(t)
					host = h.Host
					host.Config["discovery_off"] = true
					host.Config["collect"] = []string{"applications"}
					if mode == "excluded" {
						host.Config["collect"] = []string{}
					}
					// Count an unreachable snapshot in addition to the two
					// importer links that require a key on a direct read.
					const orphan = "  skippedbait@9.3.2: {}\n"
					data := strings.Replace(lockfile(t, "pnpm-lock.yaml"), "\nsnapshots:", "\n"+orphan+"snapshots:", 1)
					writeFile(t, filepath.Join(host.Root, "srv/shop-frontend/pnpm-lock.yaml"), data+"\n"+orphan)
				}
				delete(host.Config, "container_list")
				host.Config["no_names"] = hidden
				if mode == "fresh" || mode == "stale" {
					jsScan(t, h)
				} else {
					host.WriteConfig(t)
				}
				inv := sshInvocation(host, "print", "--pretty")
				if mode == "stale" {
					inv.env.Now = func() time.Time { return fixedNow.Add(16 * time.Minute) }
				}
				targets := sshInventory(t, host, inv)
				var out jsOutput
				if json.Unmarshal(inv.stdout.Bytes(), &out) != nil || (out.Collector.KeyID != "") != (mode == "fresh") {
					t.Fatal("wrong key source", hidden)
				}
				gap := targets["discovery"].Status
				if mode == "ssh" && gap != "" || mode == "stale" && gap != "stale" || mode == "missing" && gap != "absent" && gap != "invalid" {
					t.Fatal("wrong discovery gap", hidden, gap)
				}
				checkJSChannels(t, inv, host.Root, targets, !hidden && mode != "excluded")
				if mode == "excluded" || hidden && mode != "fresh" {
					for _, target := range targets {
						if target.Kind == detect.KindLockfile {
							t.Fatal("exposed unverified application")
						}
					}
					continue
				}
				if mode == "fresh" {
					checkJSFresh(t, out)
					continue
				}
				if targets["lockfile:website:composer"].Status != "read" {
					t.Fatal("lost unrelated lockfile")
				}
				checkJSDirect(t, out, targets["lockfile:website:npm"], 2, "2.1.3")
				skipped := 3
				if mode == "ssh" {
					skipped = 2
				}
				checkJSDirect(t, out, targets["lockfile:shop-frontend:pnpm"], skipped, "2.0.0")
			}
		})
	}
}

// An open configured target has exactly one existing operator diagnostic.
// No other line may refer to a service, even if it mentions a real target.
func checkJSChannels(t *testing.T, inv invocation, root string, targets map[string]detect.Target, open bool) {
	t.Helper()
	wire, diagnostics := inv.stdout.String(), inv.stderr.String()
	for _, name := range []string{root, "/srv/", "skippedbait", "string-width-cjs", "packages/shop", "express-lite>", "express-lite\\u003e", "js_proof", "configured_source"} {
		if strings.Contains(wire, name) || strings.Contains(diagnostics, name) {
			t.Fatal("local material in output")
		}
	}
	if !open && strings.Contains(wire, "sys_shop_staging") || strings.Contains(diagnostics, "sys_shop_staging") {
		t.Fatal("unexpected system disclosure")
	}
	for service, kind := range map[string]string{"website": "npm", "shop-frontend": "pnpm"} {
		id := "lockfile:" + service + ":" + kind
		expected := CollectorName + ": target " + id + " was not read completely: partial (identity_unknown)\n"
		permitted := open && targets[id].Status == "partial"
		valid := func(data string) bool {
			seen := false
			for line := range strings.SplitAfterSeq(data, "\n") {
				if !strings.Contains(line, service) {
					continue
				}
				if !permitted || seen || line != expected {
					return false
				}
				seen = true
			}
			return seen == permitted
		}
		if !open && strings.Contains(wire, service) || !valid(diagnostics) {
			t.Fatal("unexpected service disclosure")
		}
		if valid(diagnostics+id+"\n") || valid("extra "+expected+diagnostics) || valid(diagnostics+expected) {
			t.Fatal("accepted a service outside its diagnostic")
		}
	}
}

func checkJSFresh(t *testing.T, out jsOutput) {
	t.Helper()
	var npm, pnpm bool
	for _, target := range out.Targets {
		if target.Kind != detect.KindLockfile {
			continue
		}
		if strings.HasSuffix(target.ID, ":npm") {
			npm = target.Status == "read"
		}
		if strings.HasSuffix(target.ID, ":pnpm") {
			pnpm = target.Status == "partial" && target.Skipped == 1 && slices.Equal(target.Reasons, []string{"identity_unknown"})
		}
	}
	keys := map[string]bool{}
	for _, root := range out.BOM.Components {
		for _, child := range root.Components {
			if child.Version == "9.3.2" {
				t.Fatal("unreachable package emitted")
			}
			if child.Version != "4.2.3" {
				continue
			}
			for _, p := range child.Properties {
				if p.Name == detect.PropInstanceKey && len(p.Value) == 64 {
					keys[p.Value] = true
				}
			}
		}
	}
	if !npm || !pnpm || len(keys) != 2 {
		t.Fatal("lost proven aliases or orphan count", npm, pnpm, len(keys))
	}
}

func checkJSDirect(t *testing.T, out jsOutput, target detect.Target, skipped int, ms string) {
	t.Helper()
	if target.Status != "partial" || target.Skipped != skipped || !slices.Equal(target.Reasons, []string{"identity_unknown"}) || target.RefPrefix == "" {
		t.Fatal("wrong identity gap", target.Status, target.Skipped)
	}
	found := map[string]bool{}
	for _, root := range out.BOM.Components {
		for _, child := range root.Components {
			if !strings.HasPrefix(child.BOMRef, target.RefPrefix) {
				continue
			}
			if child.Name == "string-width" || child.Name == "ms" && child.Version != ms ||
				slices.ContainsFunc(child.Properties, func(p bom.Property) bool { return p.Name == detect.PropInstanceKey }) {
				t.Fatal("unverified installation retained")
			}
			found[child.BOMRef] = true
		}
	}
	direct := target.RefPrefix + "express-lite@2.1.4"
	if !found[direct] || !found[target.RefPrefix+"ms@"+ms] {
		t.Fatal("lost unambiguous dependencies")
	}
	linked := false
	for _, edges := range out.BOM.Dependencies {
		for _, ref := range edges.DependsOn {
			if strings.HasPrefix(ref, target.RefPrefix) && !found[ref] {
				t.Fatal("dangling dependency")
			}
			linked = linked || ref == direct
		}
	}
	if !linked {
		t.Fatal("lost direct edge")
	}
}
