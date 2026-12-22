package app

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

type jsOutput struct {
	BOM           bom.Document
	Collector     collectorInfo
	Targets       []detect.Target
	ContentSHA256 string `json:"content_sha256"`
}

func jsScan(t *testing.T, h *discoveryHost) {
	t.Helper()
	h.WriteConfig(t)
	scan := newInvocation(h.Host, nil, "discover")
	scan.env.Version = "0.6.0"
	if activate(scan.env) != exitOK {
		t.Fatal("scan", scan.stderr)
	}
}

func jsPrint(t *testing.T, h *testhost.Host) jsOutput {
	t.Helper()
	inv := newInvocation(h, nil, "print")
	inv.env.Version = "0.6.0"
	var out jsOutput
	if Run(inv.env) != exitOK || json.Unmarshal(inv.stdout.Bytes(), &out) != nil {
		t.Fatal("print", inv.stderr)
	}
	for _, name := range []string{"js_proof", "configured_source", "express-lite>ms", "string-width-cjs", "BAIT_ALIAS", h.Root} {
		if bytes.Contains(inv.stdout.Bytes(), []byte(name)) {
			t.Fatal("local identity material on wire")
		}
	}
	for _, root := range out.BOM.Components {
		for _, child := range root.Components {
			for _, prop := range child.Properties {
				if prop.Name == detect.PropInstanceKey && (len(prop.Value) != 64 || strings.Trim(prop.Value, "0123456789abcdef") != "") {
					t.Fatal("legacy key on wire")
				}
			}
		}
	}
	for _, path := range inv.files.open {
		if filepath.Base(path) == "salt" {
			t.Fatal("sender opened salt")
		}
	}
	return out
}

func (out jsOutput) status(id string) string {
	for _, target := range out.Targets {
		if target.ID == id {
			return target.Status
		}
	}
	return ""
}

func TestJSDelivery(t *testing.T) {
	server := newReceiver(t, nil)
	h := buildDiscoveryHostAt(t, server.server.URL)
	delete(h.Config, "container_list")
	h.WriteState(t, 70, "")
	jsScan(t, h)
	preview := jsPrint(t, h.Host)
	next := jsPrint(t, h.Host)
	if preview.ContentSHA256 == "" || preview.ContentSHA256 != next.ContentSHA256 {
		t.Fatal("unstable preview")
	}
	send := newInvocation(h.Host, server.roots(), "run")
	send.env.Version = "0.6.0"
	if Run(send.env) != exitOK || len(server.requests()) != 1 {
		t.Fatal("missing snapshot", send.stderr)
	}
	var sent jsOutput
	if json.Unmarshal(server.requests()[0].Body, &sent) != nil || sent.ContentSHA256 != preview.ContentSHA256 || sent.Collector.KeyID != preview.Collector.KeyID {
		t.Fatal("generation changed on delivery")
	}
	names, _ := identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{})
	for dir, kind := range map[string]string{"/srv/website/current": "npm", "/srv/shop-frontend": "pnpm", "/srv/blog": "npm", "/data/sites/portal": "pnpm"} {
		place := "express-lite>ms"
		if kind == "pnpm" {
			place = "packages/shop>ms"
		}
		key, err := names.Instance(kind, identity.Host, dir, place)
		if err != nil || !bytes.Contains(server.requests()[0].Body, []byte(key)) {
			t.Fatal("missing installation", kind)
		}
	}
}

func TestJSGeneration(t *testing.T) {
	h := buildDiscoveryHost(t)
	delete(h.Config, "container_list")
	const npm = `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"*","b":"*"}},"node_modules/a":{"name":"privatebaitnpm","version":"7.5.2"},"node_modules/b":{"name":"privatebaitnpm","version":"7.5.2"}}}`
	const pnpm = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a:
        version: privatebaitnpm@7.5.2
      b:
        version: privatebaitnpm@7.5.2
packages:
  privatebaitnpm@7.5.2: {}
snapshots:
  privatebaitnpm@7.5.2: {}
`
	roots := map[string]string{"/srv/website/current": "npm", "/srv/shop-frontend": "pnpm", "/srv/blog": "npm", "/data/sites/portal": "pnpm"}
	names, _ := identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{})
	for _, version := range []string{"7.5.2", "7.5.3"} {
		for dir, kind := range roots {
			lock := npm
			if kind == "pnpm" {
				lock = pnpm
			}
			writeFile(t, filepath.Join(h.Root, dir, config.LockfileNames[kind]), strings.ReplaceAll(lock, "7.5.2", version))
		}
		for _, hidden := range []bool{false, true} {
			for _, explicit := range []bool{false, true} {
				delete(h.Config, "collect")
				if explicit {
					h.Config["collect"] = []string{"applications"}
				}
				h.Config["no_names"] = hidden
				jsScan(t, h)
				out := jsPrint(t, h.Host)
				if out.Collector.KeyID != names.KeyID() || out.status("discovery") == "invalid" {
					t.Fatal("lost key source", hidden, explicit, out.status("discovery"))
				}
				seen := map[string]bool{}
				for _, root := range out.BOM.Components {
					for _, child := range root.Components {
						if child.Version != version {
							continue
						}
						if (child.Name == "privatebaitnpm") == hidden {
							t.Fatal("wrong name mode")
						}
						var key string
						for _, p := range child.Properties {
							if p.Name == detect.PropInstanceKey {
								key = p.Value
							}
						}
						if len(key) != 64 || seen[key] {
							t.Fatal("missing or duplicate installation", hidden, explicit)
						}
						seen[key] = true
						if !slices.ContainsFunc(out.BOM.Dependencies, func(d bom.Dependency) bool {
							return d.Ref == root.BOMRef && slices.Contains(d.DependsOn, child.BOMRef)
						}) {
							t.Fatal("dangling direct edge")
						}
					}
				}
				for dir, kind := range roots {
					for _, alias := range []string{"a", "b"} {
						key, err := names.Instance(kind, identity.Host, dir, alias)
						if err != nil || !seen[string(key)] {
							t.Fatal("wrong installation", kind, alias, hidden, explicit, version, len(seen))
						}
					}
				}
				if !hidden && (out.status("lockfile:website:npm") != "read" || out.status("lockfile:shop-frontend:pnpm") != "read" ||
					out.status("lockfile:website:composer") != "read") {
					t.Fatal("configured projection changed")
				}
			}
		}
	}
}

func TestJSConfiguredOnly(t *testing.T) {
	h := buildDiscoveryHost(t)
	delete(h.Config, "container_list")
	h.Config["discovery_off"] = true
	for _, hidden := range []bool{false, true} {
		h.Config["no_names"] = hidden
		jsScan(t, h)
		out := jsPrint(t, h.Host)
		if out.Collector.KeyID == "" || out.Collector.Collect == nil || !slices.Contains(*out.Collector.Collect, "applications") {
			t.Fatal("configured source lost")
		}
		got := 0
		for _, target := range out.Targets {
			if target.Kind == detect.KindLockfile && (strings.HasSuffix(target.ID, ":npm") || strings.HasSuffix(target.ID, ":pnpm")) {
				if target.Status != "read" {
					t.Fatal("configured source gap", target.Status)
				}
				got++
			}
		}
		if got != 2 {
			t.Fatal("configured mixed with automatic", got)
		}
	}
}

func TestJSUnproven(t *testing.T) {
	for _, mode := range []string{"direct", "missing", "foreign", "binding", "aborted"} {
		t.Run(mode, func(t *testing.T) {
			h := buildDiscoveryHost(t)
			delete(h.Config, "container_list")
			h.WriteConfig(t)
			if mode != "direct" {
				jsScan(t, h)
				file := filepath.Join(h.dir, "current", "applications.json")
				raw, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				key := jsPrint(t, h.Host).Collector.KeyID
				if len(key) != 64 {
					t.Fatal("no initial source")
				}
				switch mode {
				case "missing":
					field := `"key_id":"` + key + `",`
					raw = bytes.Replace(raw, []byte(field), nil, 1)
				case "foreign":
					raw = bytes.Replace(raw, []byte(key), bytes.Repeat([]byte("d"), 64), 1)
				case "binding":
					h.Config["applications"].([]map[string]any)[0]["system"] = "sys_other"
					h.WriteConfig(t)
				case "aborted":
					file = filepath.Join(h.dir, "complete")
					raw = []byte("{}")
				}
				if os.WriteFile(file, raw, 0640) != nil {
					t.Fatal("fixture")
				}
			}
			out := jsPrint(t, h.Host)
			if out.Collector.KeyID != "" || out.status("lockfile:website:npm") != "partial" ||
				out.status("lockfile:shop-frontend:pnpm") != "partial" || out.status("lockfile:website:composer") != "read" ||
				out.status("packages") != "read" {
				t.Fatal("unproven lockfile lost its partial status or hid neighbors")
			}
			jsScan(t, h)
			if jsPrint(t, h.Host).status("lockfile:website:npm") != "read" {
				t.Fatal("fresh generation did not recover")
			}
		})
	}
}

func TestJSDirectSinglePlace(t *testing.T) {
	h := testhost.Build(t, "https://ingest.example.test")
	writeFile(t, filepath.Join(h.Root, "srv/website/current/package-lock.json"), `{"lockfileVersion":3,"packages":{"":{},"node_modules/demo":{"version":"1.0.0"}}}`)
	if out := jsPrint(t, h); out.status("lockfile:website:npm") != "read" || out.status("lockfile:shop-frontend:pnpm") != "partial" {
		t.Fatal("unrelated lockfile lost")
	}
}
