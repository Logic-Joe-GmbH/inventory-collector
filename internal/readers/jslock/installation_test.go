package jslock

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func application(t *testing.T, name, data string, hidden bool) contract.Result {
	t.Helper()
	v := &view{files: map[string]string{"/app/" + name: data}}
	r := Slot().Read(input(t, v, hidden))
	clean(t, r)
	return r
}

func TestInstallationChains(t *testing.T) {
	const project = "__metadata:\n  version: 10\n\"BAIT@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"BAIT@workspace:.\"\n  dependencies:\n    debug: \"npm:^4\"\n    parent: \"npm:^1\"\n"
	const yarn = `"debug@npm:^2":
  version: 2.6.9
  resolution: "debug@npm:2.6.9"
"parent@npm:^1":
  version: 1.0.0
  resolution: "parent@npm:1.0.0"
  dependencies:
    debug: "npm:^2"
"debug@npm:^4":
  version: 4.3.7
  resolution: "debug@npm:4.3.7"
`
	const pn = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      debug:
        specifier: ^4
        version: 4.3.7
    devDependencies:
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
	for _, tc := range []struct{ file, lock string }{
		{"yarn.lock", project + yarn},
		{"yarn.lock", "# yarn lockfile v1\n" + `debug@^2:
  version "2.6.9"
parent@^1:
  version "1.0.0"
  dependencies:
    debug "^2"
debug@^4:
  version "4.3.7"
`},
		{"pnpm-lock.yaml", pn},
		{"bun.lock", `{"lockfileVersion":2,"configVersion":1,"packages":{
"parent/debug":["debug@2.6.9","",{}],"debug":["debug@4.3.7","",{}],"parent":["parent@1.0.0","",{"dependencies":{"debug":"^2"}},],},}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"BAIT"},
"node_modules/debug":{"version":"4.3.7"},"node_modules/parent":{"version":"1.0.0"},
"node_modules/parent/node_modules/debug":{"version":"2.6.9","dev":true}}}`},
	} {
		var direct, nested string
		for _, update := range []string{"4.3.7", "4.4.0"} {
			lock := strings.ReplaceAll(tc.lock, "4.3.7", update)
			r := application(t, tc.file, lock, false)
			if r.Status != "read" || len(r.Components) != 3 {
				t.Fatalf("%s: %s, got %d installations", tc.file, r.Status, len(r.Components))
			}
			refs := map[string]string{}
			for _, c := range r.Components {
				if c.Name == "debug" {
					refs[c.Version] = c.BOMRef
					if tc.file == "pnpm-lock.yaml" || tc.file == "package-lock.json" {
						if (c.Scope == "excluded") != (c.Version == "2.6.9") {
							t.Errorf("%s: wrong development scope", tc.file)
						}
					}
				}
			}
			if refs[update] == "" || refs["2.6.9"] == "" || refs[update] == refs["2.6.9"] {
				t.Fatalf("%s: direct or nested dependency lost", tc.file)
			}
			if direct != "" && (direct != refs[update] || nested != refs["2.6.9"]) {
				t.Fatalf("%s: unstable identity", tc.file)
			}
			direct, nested = refs[update], refs["2.6.9"]
		}
	}
}

func TestWorkspaceAndScopes(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{"":{"name":"BAIT"},
"node_modules/ws-a":{"resolved":"packages/ws-a","link":true},
"packages/ws-a":{"version":"1.0.0"},
"packages/ws-a/node_modules/lodash":{"version":"3.10.1","devOptional":true},
"node_modules/lodash":{"version":"4.0.0"}}}`
	r := application(t, "package-lock.json", lock, false)
	if r.Status != "read" || len(r.Components) != 3 {
		t.Fatal("lost workspace dependency")
	}
	for _, c := range r.Components {
		if c.Scope != "" {
			t.Error("unknown scope reported as development")
		}
	}
	r = application(t, "composer.lock", `{"packages":[{"name":"vendor/main","version":"1"}],"packages-dev":[{"name":"vendor/test","version":"2"},{"name":"vendor/main","version":"1"}]}`, false)
	if r.Status != "read" || len(r.Components) != 2 {
		t.Fatal("runtime and development overlap")
	}
	for _, c := range r.Components {
		if (c.Name == "vendor/test") != (c.Scope == "excluded") {
			t.Error("wrong Composer scope")
		}
	}
}

func TestContainerComposerType(t *testing.T) {
	row := func(kind string) string {
		return fmt.Sprintf(`{"name":"vendor/addon","version":"1.0","type":%q,"extra":{"installer-name":"BAIT","shopware-plugin-class":"BAIT"}}`, kind)
	}
	current, legacy := row("ibexa-bundle"), row("ezplatform-bundle")
	for _, tc := range []struct{ packages, dev, want string }{
		{current, "", "ibexa-bundle"},
		{legacy, legacy, "ezplatform-bundle"},
		{row("Ibexa-bundle"), "", ""},
		{row("ibexa-bundle-BAIT"), "", ""},
		{strings.Replace(row("library"), "BAIT", "ibexa-bundle", 1), "", ""},
		{current + "," + legacy, "", ""},
		{legacy + "," + current, "", ""},
		{current, legacy, ""},
		{legacy, current, ""},
		{current, row(""), ""},
	} {
		lock := `{"packages":[` + tc.packages + `],"packages-dev":[` + tc.dev + `]}`
		for _, hidden := range []bool{false, true} {
			v := &view{files: map[string]string{"/app/composer.lock": lock}}
			in := input(t, v, hidden)
			slot, err := in.Names.Slot("compose", "project", "service")
			if err != nil {
				t.Fatal(err)
			}
			in.Slot = slot
			r := Slot().Read(in)
			clean(t, r)
			opens := 0
			for _, name := range v.opened {
				if name == "/app/composer.lock" {
					opens++
				}
			}
			if opens != 1 || r.Status != "read" || len(r.Components) != 1 {
				t.Fatalf("unexpected Composer coverage: %d reads, %s, %d components", opens, r.Status, len(r.Components))
			}
			c := r.Components[0]
			if hidden && (c.Name != "private" || c.Purl != "") {
				t.Error("unlisted package name disclosed")
			}
			if hidden || tc.want == "" {
				if len(c.Properties) != 1 || c.Properties[0].Name != "secmon:instance-key" {
					t.Error("disclosed private or ambiguous Composer facts")
				}
			} else if c.Name != "vendor/addon" || len(c.Properties) != 2 || c.Properties[1] != (contract.Property{Name: "secmon:composer-type", Value: tc.want}) {
				t.Errorf("missing Composer type %s", tc.want)
			}
		}
	}
}

func TestInstalledFallbacksAndLinks(t *testing.T) {
	for _, tc := range []struct{ file, installed, data string }{
		{"composer.lock", "vendor/composer/installed.json", composer},
		{"package-lock.json", "node_modules/.package-lock.json", npm},
	} {
		for _, covered := range []bool{false, true} {
			v := &view{files: map[string]string{"/app/" + tc.file: tc.data, "/app/" + tc.installed: tc.data}}
			in := input(t, v, false)
			if covered {
				in.Covered = []string{tc.file}
			}
			r := read(in)
			if slices.Contains(v.opened, "/app/"+tc.installed) || covered && len(r.Components) != 0 || !covered && len(r.Components) != 1 {
				t.Fatal("unexpected fallback", tc.file)
			}
			v.alias = "/app/" + tc.file
			if !covered && read(in).Status != "unreadable" {
				t.Error("fixed link accepted")
			}
		}
	}
}

func TestAllEvidenceAndListedNames(t *testing.T) {
	const good = `"node_modules/sample":{"version":"1.2.3","resolved":"https://registry.npmjs.org/sample/-/sample-1.2.3.tgz"}`
	const missing = `"node_modules/sample":{"version":"1.2.3"}`
	for _, rows := range []string{good + "," + missing, missing + "," + good} {
		lock := `{"lockfileVersion":3,"packages":{` + rows + "}}"
		b := Parse(sample("", lock), meter{}, ".package-lock.json")
		if b.Status != "partial" || len(b.Entries) != 1 || len(b.Entries[0].Evidence) != 2 {
			t.Fatal("lost duplicate registry evidence")
		}
		p := b.Entries[0]
		pkg, err := input(t, &view{}, false).Names.Tool("npm", p.Name, p.Version, p.Evidence...)
		if err != nil || pkg.PublicName != "" {
			t.Error("incomplete evidence accepted")
		}
	}
	for _, name := range []string{"sample", "lodash", "@babel/core", "@babel/BAIT"} {
		r := application(t, "package-lock.json", strings.ReplaceAll(npm, "sample", name), true)
		if len(r.Components) != 1 || r.Status != "read" {
			t.Fatal("missing coordinate")
		}
		c := r.Components[0]
		if identity.PublicPackage("npm", name) {
			if c.Name != name || c.Purl == "" {
				t.Error("listed coordinate hidden")
			}
		} else if c.Name != "private" || c.Purl != "" || c.Version != "1.2.3" {
			t.Error("registry evidence disclosed an unlisted name")
		}
	}
	r := application(t, "composer.lock", strings.Replace(composer, "vendor/sample", "Symfony/Http-Foundation", 1), true)
	if len(r.Components) != 1 || r.Components[0].Name != "symfony/http-foundation" {
		t.Error("composer normalization")
	}
}

func TestUnknownBerryAndConflictingInstallation(t *testing.T) {
	for _, v := range []string{"7", "9", "11", "12"} {
		b := Parse(sample("", strings.Replace(berry, "version: 8", "version: "+v, 1)), meter{}, "yarn.lock")
		if b.Status != "unsupported" || len(b.Entries) != 0 {
			t.Fatal("accepted unknown Berry", v)
		}
	}
	for _, pair := range []string{"1,2", "2,1"} {
		conflict := fmt.Sprintf(`{"packages":[{"name":"vendor/pkg","version":"%c"},{"name":"vendor/pkg","version":"%c"}]}`, pair[0], pair[2])
		if r := application(t, "composer.lock", conflict, false); r.Status != "partial" || len(r.Components) != 0 {
			t.Error("conflict resolved by order")
		}
	}
}

type measuredMeter struct{ used, peak int64 }

func (m *measuredMeter) Active() bool { return true }
func (m *measuredMeter) Reserve(n int64) bool {
	if m.used+n > 128<<20 {
		return false
	}
	m.used += n
	m.peak = max(m.peak, m.used)
	return true
}
func (m *measuredMeter) Release(n int64) { m.used -= n }

func TestLargeNPM(t *testing.T) {
	for _, size := range []int{5000, 99999} {
		var data strings.Builder
		data.WriteString(`{"lockfileVersion":3,"packages":{`)
		padding := strings.Repeat("x", 45)
		if size == 5000 {
			padding = strings.Repeat("x", 370)
		}
		for i := 0; i < size; i++ {
			if i != 0 {
				data.WriteByte(',')
			}
			fmt.Fprintf(&data, `"node_modules/pkg%d":{"version":"1.2.3","integrity":"%s","dev":false}`, i, padding)
		}
		data.WriteString("}}")
		m := &measuredMeter{used: maxFile} // WithFile reserves 16 MiB.
		in := input(t, &view{files: map[string]string{"/app/package-lock.json": data.String()}}, false)
		in.Budget = m
		start := time.Now()
		r := read(in)
		t.Logf("rows=%d bytes=%d peak_reserved=%d elapsed=%v status=%s skipped=%d retained=%d", size, data.Len(), m.peak, time.Since(start), r.Status, r.Skipped, len(r.Components))
		if size == 5000 && (r.Status != "read" || len(r.Components) != size) ||
			size == 99999 && (r.Status != "truncated" || r.Skipped == 0) {
			t.Error("incorrect budget outcome")
		}
	}
}
