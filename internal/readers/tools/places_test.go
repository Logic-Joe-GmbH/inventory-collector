package tools

import (
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func TestIncompleteEvidence(t *testing.T) {
	const dir = first + "/.npm-global/lib/node_modules"
	const source = dir + "/.package-lock.json"
	v := &view{dirs: map[string][]string{dir: {"bravo"}}, files: map[string]string{
		dir + "/bravo/package.json": bravo, source: lock,
	}}
	in := input(t, v, false)
	in.Homes = []string{first}
	complete := read(in)
	if complete.Status != "read" || len(complete.Components) != 1 || complete.Components[0].Purl != "pkg:npm/bravo@2.0.0" {
		t.Fatal("positive evidence missing")
	}
	// Leave bravo's evidence intact. Only an unrelated entry is malformed.
	v.files[source] = strings.Replace(lock, "node_modules/charlie", "invalid", 1)
	r := read(in)
	clean(t, r)
	if r.Status != "partial" || r.Skipped == 0 || len(r.Components) != 1 {
		t.Fatal("unreported incomplete evidence")
	}
	c := r.Components[0]
	if c.BOMRef != complete.Components[0].BOMRef || len(c.Name) != 64 || c.Purl != "" || c.Version != "2.0.0" {
		t.Fatal("trusted incomplete evidence")
	}
}

func TestVanishedManifest(t *testing.T) {
	v := cliFixture()
	delete(v.files, global+"/bravo/package.json")
	r := read(input(t, v, false))
	if r.Status != "partial" || r.Skipped != 1 || len(r.Components) != 2 {
		t.Fatal("lost listed manifest without a gap")
	}
}

func TestPnpm12Installs(t *testing.T) {
	const root = first + "/.local/share/pnpm/global"
	const id = "e3-0123456789abcdef-0"
	const lockfile = root + "/v11/" + id + "/pnpm-lock.yaml"
	const data = "lockfileVersion: '9.0'\npackages:\n  qzmark-cli@1.2.3:\n    resolution: {integrity: sha512-test}\n"
	index := strings.Repeat("a", 64)
	v := &view{dirs: map[string][]string{root: {"v11"}, root + "/v11": {id, index}}, files: map[string]string{lockfile: data}}
	in := input(t, v, false)
	in.Homes = []string{first}
	r := read(in)
	clean(t, r)
	if r.Status != "read" || len(r.Components) != 1 || !strings.HasPrefix(r.Components[0].BOMRef, "pnpm/") ||
		r.Components[0].Properties[1].Value != "person" || !slices.Contains(v.opened, lockfile) {
		t.Fatal("pnpm 12 install not read")
	}
	v.dirs[root+"/v11"] = []string{index}
	if r = read(in); r.Status != "partial" || r.Skipped != 1 {
		t.Fatal("index alone treated as complete")
	}
	v.dirs[root+"/v11"] = []string{id, "private", "c9-0123456789abcdef-x"}
	v.listed, v.opened = nil, nil
	r = read(in)
	if r.Status != "partial" || r.Skipped != 2 || len(r.Components) != 1 {
		t.Fatal("unrecognized pnpm layout reported complete")
	}
	for _, p := range v.listed {
		if strings.HasPrefix(p, root+"/v11/") {
			t.Fatal("listed below installation level")
		}
	}
	for _, p := range v.opened {
		if strings.HasPrefix(p, root+"/") && p != lockfile {
			t.Fatal("unrecognized pnpm path opened")
		}
	}
	v.dirs[root+"/v11"] = []string{id}
	delete(v.files, lockfile)
	if r = read(in); r.Status != "partial" || r.Skipped != 1 {
		t.Fatal("missing installation lock ignored")
	}
	delete(v.dirs, root+"/v11")
	if r = read(in); r.Status != "partial" || r.Skipped != 1 {
		t.Fatal("missing pnpm group ignored")
	}
}

func TestOnlyOversizedToolsRemainPartial(t *testing.T) {
	v := &view{dirs: map[string][]string{global: {"bravo", "charlie"}}, files: map[string]string{}}
	for name, size := range map[string]int{"bravo": 65, "charlie": 128} {
		const prefix = "1.0.0-rc."
		version := prefix + strings.Repeat("1", size-len(prefix))
		v.files[global+"/"+name+"/package.json"] = `{"name":"` + name + `","version":"` + version + `"}`
	}
	r := read(input(t, v, false))
	if r.Status != "partial" || r.Skipped != 2 || len(r.Components) != 0 {
		t.Fatal("expected a counted gap for each omitted tool", r.Status, r.Skipped, len(r.Components))
	}
}

func TestUnresolvedToolProjection(t *testing.T) {
	for _, eco := range []string{"pnpm", "yarn", "bun", "composer"} {
		name := "lodash"
		if eco == "composer" {
			name = "phpunit/phpunit"
		}
		for _, hidden := range []bool{false, true} {
			inv := inventory{in: input(t, &view{}, hidden), seen: map[string]string{}, out: contract.Result{Status: "read"}}
			inv.packageAt(eco, "/opt/test", "person", name, "1.2.3", true)
			if inv.out.Status != "partial" || inv.out.Skipped != 1 || len(inv.out.Components) != 0 {
				t.Fatal("unresolved tool was not counted and omitted", eco, hidden)
			}
			// A rejected entry must not claim the reference of a later valid one.
			inv.packageAt(eco, "/opt/test", "person", name, "1.2.4", false)
			if inv.out.Skipped != 1 || len(inv.out.Components) != 1 || inv.out.Components[0].Version != "1.2.4" {
				t.Fatal("lost valid tool after unresolved entry", eco, hidden)
			}
		}
	}
}

func TestToolVersionProjection(t *testing.T) {
	for _, tc := range []struct {
		eco, name, version string
	}{
		{"composer", "sample/hidden", "dev-privatebait"},
		{"npm", "lodash", "1.0.0+privatebait"},
		{"pnpm", "qzmark", "1.0.0-privatebait"},
		{"yarn", "qzmark", "1.0.0+privatebait"},
		{"bun", "lodash", "1.0.0-privatebait"},
		{"pypi", "httpie", "3.2.4+privatebait"},
		{"pypi", "qzmark", "3.2.4+privatebait"},
	} {
		for _, place := range []string{"system", "person"} {
			inv := inventory{in: input(t, &view{}, true), seen: map[string]string{}}
			inv.packageAt(tc.eco, "/opt/test", place, tc.name, tc.version, true)
			if len(inv.out.Components) != 1 {
				t.Fatal("lost package", tc.eco, place)
			}
			kind := tc.eco
			if kind != "pypi" && kind != "composer" {
				kind = "npm"
			}
			// Compare every outward field to the shared version policy.
			got := inv.out.Components[0]
			want := inv.in.ApplicationPackage(contract.Component{}, kind, tc.name, tc.version, identity.PublicPackage(kind, tc.name), true)
			if got.Name != want.Name || got.Purl != want.Purl || got.Version != want.Version ||
				len(got.Properties) < 2 || !slices.Equal(got.Properties[2:], want.Properties) ||
				strings.Contains(got.BOMRef, "privatebait") {
				t.Fatal("bypassed release policy", tc.eco, place)
			}
		}
	}
}
