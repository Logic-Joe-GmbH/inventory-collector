package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
)

func TestCMSConfiguredPlace(t *testing.T) {
	both := []string{"applications", "cms"}
	only := []string{"cms"}
	for _, hidden := range []bool{false, true} {
		for _, tc := range []struct {
			name    string
			collect []string
			off     bool
			app     bool
			cms     bool
		}{
			{"both", both, false, true, true},
			{"default", nil, false, true, true},
			{"manual", both, true, true, true},
			{"cms", only, false, false, true},
			{"cms-off-apps", only, true, false, true},
			{"apps", []string{"applications"}, false, true, false},
			{"veto", both, false, true, false},
			{"neither", []string{}, false, false, false},
			{"alias", both, false, true, true},
			{"alias-only", only, false, false, true},
			{"excluded", both, false, true, false},
			{"outside", both, false, true, false},
			{"outside-only", only, false, false, false},
		} {
			t.Run(fmt.Sprintf("%s/hidden=%t", tc.name, hidden), func(t *testing.T) {
				h := configuredSite(t, hidden)
				if tc.collect != nil {
					h.Config["collect"] = tc.collect
				}
				h.Config["discovery_off"] = tc.off
				entry := h.Config["applications"].([]map[string]any)[0]
				site := entry["path"].(string)
				switch tc.name {
				case "alias", "alias-only":
					if err := os.Symlink("site", filepath.Join(h.Root, "srv/alias")); err != nil {
						t.Fatal(err)
					}
				case "veto":
					h.Config["discovery_cms_off"] = true
				case "excluded":
					h.Config["discovery_exclude"] = []string{"/srv/site"}
				case "outside", "outside-only":
					dst := filepath.Join(h.Root, "outside")
					if err := os.Rename(site, dst); err != nil {
						t.Fatal(err)
					}
					site, entry["path"] = dst, dst
				}
				scopeWordPress(t, site)
				writeFile(t, filepath.Join(site, "package-lock.json"), `{"lockfileVersion":3,"packages":{"node_modules/unused":{"version":"7.6.54"}}}`)
				h.WriteConfig(t)
				scan := newInvocation(h.Host, nil, "discover")
				scan.env.Version = "0.6.0"
				if activate(scan.env) != exitOK {
					t.Fatal("configured discovery", scan.stderr)
				}
				preview := sshInvocation(h.Host, "print")
				sshInventory(t, h.Host, preview)
				wire := preview.stdout.Bytes()
				var out jsOutput
				if json.Unmarshal(wire, &out) != nil {
					t.Fatal("broken preview")
				}
				var service string
				for _, c := range out.BOM.Components {
					if strings.HasPrefix(c.BOMRef, "app:") {
						if service != "" {
							t.Fatal("duplicate site")
						}
						service = strings.TrimPrefix(c.BOMRef, "app:")
					}
				}
				if bytes.Contains(wire, []byte("5.3.74")) != tc.cms {
					t.Fatal("configured CMS missing or outside scope")
				}
				if (service != "") != (tc.app || tc.cms) || (service == "manualtest") != (tc.app && !hidden) ||
					bytes.Contains(wire, []byte("4.6.43")) != tc.app || bytes.Contains(wire, []byte("7.6.54")) {
					t.Fatal("incorrect configured application or lock")
				}
				if tc.cms && !tc.app {
					checkCMSRoot(t, wire, hidden)
				}
				if !tc.app || hidden {
					for _, bait := range []string{"manualtest", "sys_manual", "privatebait"} {
						if bytes.Contains(wire, []byte(bait)) {
							t.Fatal("configured name escaped")
						}
					}
				}
				var siteSeen, lockSeen bool
				for _, target := range out.Targets {
					switch target.Kind {
					case detect.KindCMSExtensions:
						if siteSeen || target.Status != "read" || target.ID != "cms:"+service+":wordpress" || target.RefPrefix != "app:"+service+"/cms/wordpress/" {
							t.Fatal("duplicate or misbound site")
						}
						siteSeen = true
					case detect.KindLockfile:
						if lockSeen || target.Status != "read" || target.ID != "lockfile:"+service+":composer" {
							t.Fatal("duplicate or misbound lock")
						}
						lockSeen = true
					}
				}
				if siteSeen != tc.cms || lockSeen != tc.app {
					t.Fatal("missing or invented target")
				}
				for _, p := range append(scan.files.open, preview.files.open...) {
					if strings.HasSuffix(p, "/package-lock.json") || !tc.app && strings.HasSuffix(p, "/composer.lock") ||
						!tc.cms && strings.HasSuffix(p, "/wp-includes/version.php") {
						t.Fatal("opened excluded input")
					}
				}
			})
		}
	}
}

func TestCMSConfiguredIdentity(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		h := configuredSite(t, hidden)
		server := newReceiver(t, nil)
		h.Config["platform_url"] = server.server.URL
		entry := h.Config["applications"].([]map[string]any)[0]
		entry["kind"] = []string{"composer", "npm"}
		dir := entry["path"].(string)
		scopeWordPress(t, dir)
		writeFile(t, filepath.Join(dir, "package-lock.json"), `{"lockfileVersion":3,"packages":{"":{},"node_modules/demo":{"version":"7.6.54"}}}`)
		var parent, lock, plugin string
		for i := range 3 {
			h.Config["collect"] = []string{"applications"}
			if i != 0 {
				h.Config["collect"] = []string{"applications", "cms"}
			}
			h.Config["discovery_off"] = i == 2
			jsScan(t, h)
			out := jsPrint(t, h.Host)
			sites, packages, extensions := 0, 0, 0
			for _, c := range out.BOM.Components {
				if !strings.HasPrefix(c.BOMRef, "app:") {
					continue
				}
				sites++
				if i == 0 {
					parent = c.BOMRef
				}
				if c.BOMRef != parent {
					t.Fatal("application key changed")
				}
				for _, kid := range c.Components {
					if kid.Version == "7.6.54" {
						packages++
						if i == 0 {
							lock = kid.BOMRef
						}
						if kid.BOMRef != lock || !strings.HasPrefix(lock, parent+"/npm/") {
							t.Fatal("lockfile identity changed")
						}
					}
					if kid.Name == "wordpress" && len(kid.Components) == 1 {
						extensions++
						if i == 1 {
							plugin = kid.Components[0].BOMRef
						}
						if kid.Components[0].BOMRef != plugin || !strings.HasPrefix(plugin, parent+"/cms/wordpress/plugins/") {
							t.Fatal("extension identity changed")
						}
					}
				}
			}
			if sites != 1 || packages != 1 || extensions != min(i, 1) {
				t.Fatal("lost or duplicated identity", sites, packages, extensions)
			}
			if i == 2 {
				send := newInvocation(h.Host, server.roots(), "run")
				send.env.Version = "0.6.0"
				var delivered jsOutput
				if Run(send.env) != exitOK || len(server.requests()) != 1 || json.Unmarshal(server.requests()[0].Body, &delivered) != nil ||
					delivered.ContentSHA256 != out.ContentSHA256 || !bytes.Contains(server.requests()[0].Body, []byte("5.3.74")) {
					t.Fatal("configured delivery diverged", send.stderr)
				}
			}
		}
	}
}

func TestCMSConfiguredProof(t *testing.T) {
	h := configuredSite(t, false)
	h.Config["collect"] = []string{"applications", "cms"}
	entry := h.Config["applications"].([]map[string]any)[0]
	scopeWordPress(t, entry["path"].(string))
	jsScan(t, h)
	s := loadSelection(t, h, true)
	if len(s.found.VerifiedCMS["manualtest"].Targets) != 1 {
		t.Fatal("configured CMS not bound")
	}
	entry["service"] = "other"
	h.WriteConfig(t)
	loadSelection(t, h, false)

	// A missing configured JS lock cannot turn into a read or a new
	// search. The CMS measurement has its own independent proof.
	entry["kind"] = []string{"npm"}
	jsScan(t, h)
	out := jsPrint(t, h.Host)
	if out.status("discovery") != "partial" || out.status("cms:other:wordpress") != "read" ||
		out.status("lockfile:other:npm") != "not_collected" {
		t.Fatal("lockfile failure lost or overrode CMS evidence")
	}
}
