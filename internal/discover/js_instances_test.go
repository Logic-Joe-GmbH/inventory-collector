package discover

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/jslock"
)

func TestJSReferenceAndSource(t *testing.T) {
	r := newRoot(t)
	r.file("/srv/demo/package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"name":"demo","version":"1.0.0"}}}`)
	result, files := r.find(Options{})
	cfg := &config.Config{}
	stamp := Stamp{Generation: "gen-0123456789abcdef", Collected: time.Unix(1800000000, 0).UTC()}
	names := testPolicy()
	l, inv, obs := assembleSources(files, &result, cfg, stamp, true, names, nil)
	l.KeyID = names.KeyID()
	inv.JSProof = jsProof(l)
	// Recompute the file checksums even for a hostile manifest.
	decode := func() error {
		ib, _ := json.Marshal(inv)
		ob, _ := json.Marshal(obs)
		l.Inventory, l.Observations = ref(ib), ref(ob)
		lb, _ := json.Marshal(l)
		_, err := (Store{Now: stamp.Collected}).decode(cfg, stamp.Generation, lb, ib, ob)
		return err
	}
	if len(inv.Components) != 1 || len(inv.Components[0].Components) != 1 || decode() != nil {
		t.Fatal("invalid baseline")
	}
	inv.JSProof = ""
	if decode() == nil {
		t.Fatal("unbound source accepted")
	}
	inv.JSProof = jsProof(l)
	child := &inv.Components[0].Components[0]
	key, _ := names.Instance("npm", identity.Host, "/srv/demo", "a")
	if child.Properties[0].Name != detect.PropInstanceKey || child.Properties[0].Value != string(key) {
		t.Fatal("wrong installation")
	}
	for _, bad := range []string{"a", "parent>demo", strings.Repeat("0", 64), strings.Repeat("A", 64)} {
		child.Properties[0].Value = bad
		if decode() == nil {
			t.Fatal("raw or malformed key accepted")
		}
	}
	child.Properties[0].Value = string(key)
	child.BOMRef += "/" + strings.Repeat("f", 64)
	if decode() == nil {
		t.Fatal("foreign reference accepted")
	}
	for _, source := range []*identity.Policy{nil, {}} {
		if _, err := jsInstance(source, identity.Host, "/srv/demo", "npm", "a"); err == nil {
			t.Fatal("missing policy accepted")
		}
	}
}

type jsView struct {
	contract.View
	path, data string
}

type jsFile struct {
	errorFile
	path string
}

func (f jsFile) Resolved() string { return f.path }

func (v jsView) WithFile(path string, _ contract.Limits, read func(contract.File) error) error {
	if path != v.path {
		return contract.ErrNotExist
	}
	return read(jsFile{errorFile{Reader: bytes.NewReader([]byte(v.data))}, path})
}

// Container manifests are read by the registry, not the host parser.
func TestJSContainerInstallations(t *testing.T) {
	const npm = `{"lockfileVersion":3,"packages":{"":{},"node_modules/debug":{"version":"4.3.7"},"node_modules/parent":{"version":"1.0.0"},"node_modules/parent/node_modules/debug":{"version":"2.6.9"}}}`
	const pnpm = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      debug:
        version: 4.3.7
      parent:
        version: 1.0.0
packages:
  debug@2.6.9: {}
  parent@1.0.0: {}
  debug@4.3.7: {}
snapshots:
  debug@4.3.7: {}
  debug@2.6.9: {}
  parent@1.0.0:
    dependencies:
      debug: 2.6.9
`
	for file, data := range map[string]string{"package-lock.json": npm, "pnpm-lock.yaml": pnpm} {
		seen := map[string]bool{}
		for _, slot := range []identity.SlotKey{identity.Host, identity.SlotKey(strings.Repeat("a", 64)), identity.SlotKey(strings.Repeat("b", 64))} {
			var previous []string
			for _, version := range []string{"4.3.7", "4.4.0"} {
				view := jsView{path: "/srv/demo/" + file, data: strings.ReplaceAll(data, "4.3.7", version)}
				in := contract.Input{Application: "/srv/demo", Slot: slot, Names: testPolicy(), Files: view, Budget: &errorView{}}
				result := jslock.Slot().Read(in)
				if result.Status != "read" || len(result.Components) != 3 {
					t.Fatal("registry lost installations", file, result.Status, len(result.Components))
				}
				var keys []string
				for _, c := range result.Components {
					props, ok := properties(c)
					key := props[detect.PropInstanceKey]
					if !ok || !digestKey(key) || previous == nil && seen[key] {
						t.Fatal("missing key or collision across placements")
					}
					keys = append(keys, key)
					seen[key] = true
				}
				slices.Sort(keys)
				if previous != nil && !slices.Equal(previous, keys) {
					t.Fatal("version changed placement")
				}
				previous = keys
			}
		}
	}
}

func TestJSPnpmImporterKeys(t *testing.T) {
	names := testPolicy()
	first, err := jsInstance(names, identity.Host, "/srv/demo", "pnpm", "apps/site/front>child")
	want, errWant := names.Instance("pnpm", identity.Host, "/srv/demo", "apps/site/front>child")
	second, errSecond := jsInstance(names, identity.Host, "/srv/demo", "pnpm", "apps/site/back>child")
	if err != nil || errWant != nil || errSecond != nil || first != string(want) || first == second {
		t.Fatal("wrong importer binding")
	}
	if _, err := jsInstance(names, identity.Host, "/srv/demo", "pnpm", "x>y>child"); err == nil {
		t.Fatal("pnpm dependency chain accepted")
	}
	if _, err := jsInstance(names, identity.Host, "/srv/demo", "npm", "x>y>child"); err != nil {
		t.Fatal("nested npm installation rejected")
	}
	l := list{Applications: []listEntry{{Kind: []string{"npm"}}}}
	before := jsProof(l)
	l.Applications[0].Kind = []string{"pnpm"}
	if jsProof(l) == before {
		t.Fatal("accepted a previous pnpm projection")
	}
}
