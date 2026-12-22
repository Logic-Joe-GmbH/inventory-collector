package discover

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/mounts"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cargo"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/tools"
)

// Substitute file access and registry dispatch. Keep the tools reader, the
// split into ecosystem targets and the sender's generation checks intact.
type toolInputs struct {
	errorRegistry
	contract.View
	names        *identity.Policy
	files        map[string]string
	dirs         map[string][]string
	faults       map[string]error
	skippedHomes int
}

func (v *toolInputs) ReadDir(path string) ([]string, error) {
	if entries, ok := v.dirs[path]; ok {
		return entries, nil
	}
	return nil, contract.ErrNotExist
}

func (v *toolInputs) WithFile(path string, _ contract.Limits, read func(contract.File) error) error {
	if err := v.faults[path]; err != nil {
		return err
	}
	data, ok := v.files[path]
	if !ok {
		return contract.ErrNotExist
	}
	return read(jsFile{errorFile{Reader: bytes.NewReader([]byte(data))}, path})
}

const toolHome = "/home/sample"

func (v *toolInputs) Run(_ context.Context, p readers.Place) []readers.Target {
	spec := tools.Slot()
	in := contract.Input{Slot: p.Slot, Homes: p.Homes, Files: v, Budget: &errorView{}, Names: v.names}
	r := spec.Read(in)
	id := spec.Target
	if p.Slot != identity.Host {
		id = "container:" + string(p.Slot) + "/" + id
	}
	rows := []readers.Target{{ID: id, Family: spec.Family, Kind: spec.Kind, Slot: p.Slot, Status: r.Status, Skipped: r.Skipped, Components: r.Components, ToolResults: r.ToolResults}}
	if _, ok := v.files[toolHome+"/.cargo/.crates2.json"]; ok && p.Slot == identity.Host {
		spec := cargo.Slot()
		r := spec.Read(in)
		rows = append(rows, readers.Target{ID: spec.Target, Family: spec.Family, Kind: spec.Kind, Slot: p.Slot, Status: r.Status, Skipped: r.Skipped, Components: r.Components})
	}
	return rows
}

func toolFiles(source, input string) *toolInputs {
	const global = "/usr/local/lib/node_modules"
	v := &toolInputs{files: map[string]string{}, dirs: map[string][]string{}}
	v.dirs[global] = []string{"lodash"}
	v.files[global+"/lodash/package.json"] = `{"name":"lodash","version":"4.17.21"}`
	if source == "composer" {
		v.files[toolHome+"/.config/composer/vendor/composer/installed.json"] = input
		return v
	}
	version := input
	switch source {
	case "pipx":
		const env = "/opt/pipx/venvs/example"
		const site = env + "/lib/python3.12/site-packages"
		v.dirs["/opt/pipx/venvs"] = []string{"example"}
		v.dirs[env+"/lib"] = []string{"python3.12"}
		v.dirs[site] = []string{"qztool.dist-info"}
		v.files[site+"/qztool.dist-info/METADATA"] = "Name: qztool\nVersion: " + version + "\n"
	case "pnpm":
		dir := toolHome + "/.local/share/pnpm/global"
		v.dirs[dir] = []string{"5"}
		v.files[dir+"/5/pnpm-lock.yaml"] = "lockfileVersion: '9.0'\npackages:\n  'qztool@" + version + "': {}\n"
	case "yarn":
		v.files[toolHome+"/.config/yarn/global/yarn.lock"] = "# yarn lockfile v1\nqztool@1:\n  version \"" + version + "\"\n"
	case "bun":
		v.files[toolHome+"/.bun/install/global/bun.lock"] = fmt.Sprintf(`{"lockfileVersion":1,"packages":{"qztool":["qztool@%s","",{}]}}`, version)
	default:
		dir := global
		if strings.HasPrefix(source, "home") {
			dir = toolHome + "/.npm-global/lib/node_modules"
		}
		v.dirs[dir] = append(v.dirs[dir], "qztool")
		v.files[dir+"/qztool/package.json"] = fmt.Sprintf(`{"name":"qztool","version":%q}`, version)
		if strings.HasSuffix(source, "-proof") {
			v.files[dir+"/.package-lock.json"] = fmt.Sprintf(`{"lockfileVersion":3,"packages":{"node_modules/qztool":{"version":"%s","resolved":"https://registry.npmjs.org/qztool/-/qztool-%s.tgz"}}}`, version, version)
		}
	}
	return v
}

func TestToolResultBoundary(t *testing.T) {
	const composer = toolHome + "/.config/composer/vendor/composer/installed.json"
	const peer = `[{"name":"symfony/http-foundation","version":"v6.4.1"}]`
	const crates = toolHome + "/.cargo/.crates2.json"
	const registry = "registry+https://github.com/rust-lang/crates.io-index"
	long := "1.0.0-rc." + strings.Repeat("1", 56)
	check := func(t *testing.T, found Found, id, status string, skipped int) {
		t.Helper()
		for _, row := range found.Targets {
			if row.ID == id {
				if row.Status != status || row.Skipped != skipped {
					t.Errorf("%s got %s/%d, want %s/%d", id, row.Status, row.Skipped, status, skipped)
				}
				return
			}
		}
		t.Errorf("missing target %s", id)
	}
	ecosystems := []string{"npm", "pnpm", "yarn", "bun", "composer", "pipx", "go"}
	for _, source := range []string{"system-proof", "home", "pnpm", "yarn", "bun", "pipx"} {
		t.Run(source, func(t *testing.T) {
			v := toolFiles(source, long)
			v.files[composer] = peer
			v.files[crates] = fmt.Sprintf(`{"installs":{"ripgrep 1.2.3 (%s)":{}}}`, registry)
			found, _ := decodeGlobalTools(t, v, false, false)
			affected := source
			if source == "system-proof" || source == "home" {
				affected = "npm"
			}
			check(t, found, "tools:cargo", "read", 0)
			for _, eco := range ecosystems {
				if eco == affected {
					check(t, found, "tools:"+eco, "partial", 1)
				} else {
					check(t, found, "tools:"+eco, "read", 0)
				}
			}
			var added bool
			for _, c := range found.Document.Components {
				if c.Purl == "pkg:composer/symfony/http-foundation@6.4.1" && strings.HasPrefix(c.BOMRef, "tools:composer/") {
					added = true
				}
			}
			if !added || len(found.Document.Components) != 3 {
				t.Fatal("lost Composer neighbor or leaked oversized tool")
			}
		})
	}
	t.Run("full", func(t *testing.T) {
		v := toolFiles("system-proof", long[:64])
		v.files[composer] = peer
		found, _ := decodeGlobalTools(t, v, false, false)
		for _, eco := range ecosystems {
			check(t, found, "tools:"+eco, "read", 0)
		}
		if len(found.Document.Components) != 3 {
			t.Fatal("lost a valid tool")
		}
	})
	t.Run("absent", func(t *testing.T) {
		found, _ := decodeGlobalTools(t, &toolInputs{}, false, false)
		for _, eco := range ecosystems {
			check(t, found, "tools:"+eco, "absent", 0)
		}
	})
	t.Run("hidden", func(t *testing.T) {
		v := toolFiles("home", long)
		v.files[composer] = peer
		// The long version is already concealed. Only the missing manifest counts.
		v.dirs["/usr/lib/node_modules"] = []string{"missing"}
		found, _ := decodeGlobalTools(t, v, true, false)
		check(t, found, "tools:npm", "partial", 1)
		check(t, found, "tools:composer", "read", 0)
	})
	t.Run("mixed", func(t *testing.T) {
		v := toolFiles("system", long)
		v.dirs[toolHome+"/.npm-global/lib/node_modules"] = []string{"missing"}
		v.files[composer] = peer
		v.files[crates] = fmt.Sprintf(`{"installs":{"ripgrep %s (%s)":{}}}`, long, registry)
		v.faults = map[string]error{toolHome + "/.config/yarn/global/yarn.lock": contract.ErrTooLarge}
		found, _ := decodeGlobalTools(t, v, false, false)
		check(t, found, "tools:npm", "partial", 2)
		check(t, found, "tools:yarn", "truncated", 1)
		check(t, found, "tools:composer", "read", 0)
		check(t, found, "tools:cargo", "partial", 1)
	})
	t.Run("unknown-home", func(t *testing.T) {
		v := toolFiles("system", long)
		v.files[composer] = peer
		v.files[crates] = fmt.Sprintf(`{"installs":{"ripgrep 1.2.3 (%s)":{}}}`, registry)
		v.skippedHomes = 1
		found, _ := decodeGlobalTools(t, v, false, false)
		check(t, found, "tools:npm", "partial", 2)
		for _, eco := range []string{"pnpm", "yarn", "bun", "composer", "pipx", "go", "cargo"} {
			check(t, found, "tools:"+eco, "partial", 1)
		}
	})
	t.Run("budget", func(t *testing.T) {
		v := toolFiles("composer", peer)
		v.faults = map[string]error{toolHome + "/.bun/install/global/bun.lock": contract.ErrBudget}
		found, _ := decodeGlobalTools(t, v, false, false)
		for _, eco := range ecosystems {
			check(t, found, "tools:"+eco, "truncated", 1)
		}
	})
	t.Run("aborted", func(t *testing.T) {
		v := toolFiles("composer", peer)
		v.faults = map[string]error{toolHome + "/.bun/install/global/bun.lock": contract.ErrDenied}
		found, _ := decodeGlobalTools(t, v, false, false)
		for _, eco := range ecosystems {
			check(t, found, "tools:"+eco, "unreadable", 1)
		}
		if len(found.Document.Components) != 0 {
			t.Fatal("kept tools from an aborted read")
		}
	})
	t.Run("slot", func(t *testing.T) {
		v := toolFiles("system", long)
		v.files[composer] = peer
		found, prefix := decodeGlobalTools(t, v, false, true)
		check(t, found, strings.TrimSuffix(prefix, "/"), "partial", 1)
		check(t, found, prefix+"tools:npm", "partial", 1)
		check(t, found, prefix+"tools:composer", "partial", 0)
	})
}

func TestGlobalToolVersionLength(t *testing.T) {
	for _, source := range []string{"system", "system-proof", "home", "home-proof", "composer", "pipx", "pnpm", "yarn", "bun"} {
		for _, size := range []int{64, 65} {
			const prefix = "1.0.0-rc."
			version := prefix + strings.Repeat("1", size-len(prefix))
			for _, hidden := range []bool{false, true} {
				for _, slot := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%d/hidden=%t/slot=%t", source, size, hidden, slot), func(t *testing.T) {
						checkGlobalToolVersion(t, source, version, hidden, slot)
					})
				}
			}
		}
	}
}

func TestGlobalToolVersionForms(t *testing.T) {
	for _, tc := range []struct {
		label, eco, input   string
		hidden              bool
		name, version, purl string // No name means the entire entry must be skipped.
	}{
		{"dev", "composer", `[{"name":"phpunit/phpunit","version":"dev-main"}]`, false, "", "", ""},
		{"source", "composer", `[{"name":"phpunit/phpunit","version":"1.2.3","source":{"url":"https://bait.invalid"}}]`, true, "", "", ""},
		{"release", "composer", `[{"name":"phpunit/phpunit","version":"1.2.3"}]`, true, "phpunit/phpunit", "1.2.3", "pkg:composer/phpunit/phpunit@1.2.3"},
		{"hidden-dev", "composer", `[{"name":"phpunit/phpunit","version":"dev-main"}]`, true, "phpunit/phpunit", "", "pkg:composer/phpunit/phpunit"},
		{"epoch", "pipx", "1!2.0.0", false, "qztool", "1!2.0.0", "pkg:pypi/qztool@1!2.0.0"},
		{"hidden-epoch", "pipx", "1!2.0.0", true, "private", "", ""},
	} {
		for _, slot := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/slot=%t", tc.label, slot), func(t *testing.T) {
				found, prefix := decodeGlobalTools(t, toolFiles(tc.eco, tc.input), tc.hidden, slot)
				id := prefix + "tools:" + tc.eco
				status, skipped := "read", 0
				if tc.name == "" {
					status, skipped = "partial", 1
				}
				var covered, peer, tool bool
				for _, row := range found.Targets {
					if row.ID == id {
						covered = row.Status == status && row.Skipped == skipped
					}
					if tc.label == "dev" && (row.Kind == "tools" || strings.HasPrefix(row.ID, "container")) {
						t.Log(row.ID, row.Status, "skipped", row.Skipped)
						if row.Count != nil {
							t.Log(row.ID, "count", *row.Count)
						}
					}
				}
				doc, err := bom.Encode(found.Document)
				if err != nil || bytes.Contains(doc, []byte("bait.invalid")) || bytes.Contains(doc, []byte(toolHome)) {
					t.Fatal("invalid outgoing tool document")
				}
				for _, c := range found.Document.Components {
					if c.Purl == "pkg:npm/lodash@4.17.21" && c.Name == "lodash" && c.Version == "4.17.21" {
						peer = true
					} else if strings.HasPrefix(c.BOMRef, id+"/") && c.Name == tc.name && c.Version == tc.version && c.Purl == tc.purl {
						tool = true
					}
				}
				if !covered || !peer || tool != (tc.name != "") || len(found.Document.Components) != 2-skipped {
					t.Fatal("wrong coverage, neighbor or tool projection", covered, peer, tool, len(found.Document.Components))
				}
			})
		}
	}
}

func TestPipxEpochBoundaries(t *testing.T) {
	instance, key := strings.Repeat("a", 64), strings.Repeat("b", 64)
	valid := func(format, version string, hidden bool) bool {
		prefix := "tools:" + format + "/"
		c := bom.Component{
			Type: "application", Name: "requests", Version: version,
			BOMRef: prefix + instance + "/" + key,
			Purl:   packagePURL(ecosystem(format), "requests", version),
			Properties: []bom.Property{
				{Name: "secmon:instance-key", Value: instance},
				{Name: "secmon:install-place", Value: "system"},
			},
		}
		return validTree(c, prefix, "tools", hidden, 1, map[string]bool{}, testPolicy())
	}
	const epoch = "1!2.0.0"
	if !valid("pipx", epoch, false) || !valid("pipx", "2.0", true) || !valid("npm", "2.0", false) {
		t.Fatal("lost valid tool release")
	}
	if valid("pipx", epoch, true) || valid("npm", epoch, false) {
		t.Fatal("epoch outside open pipx")
	}
	for _, v := range []string{"1!2!3", "1!", "!2", "1!2+tag!", epoch + strings.Repeat("0", 65-len(epoch))} {
		if valid("pipx", v, false) {
			t.Fatal("invalid or oversized Python release accepted", v)
		}
	}
}

func decodeGlobalTools(t *testing.T, reg *toolInputs, hidden, slot bool) (Found, string) {
	t.Helper()
	cfg := &config.Config{NoNames: hidden, Collect: []string{"containers", "tools"}}
	names, err := cfg.Names(bytes.Repeat([]byte{1}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	reg.names = names
	stamp := Stamp{Generation: "gen-0123456789abcdef", Collected: time.Date(2026, 12, 16, 8, 1, 0, 0, time.UTC)}
	l, inv, obs := assemble(nil, &Result{Containers: ContainersNotCollected}, cfg, stamp)
	l.SkippedHomes = reg.skippedHomes
	l.KeyID = names.KeyID()
	var prefix string
	ctx := context.Background()
	if slot {
		v := cargoList{&errorView{now: stamp.Collected}, 1}
		in := contract.Input{Now: v.now, Files: v, Budget: v, Slot: identity.Host, Names: names}
		search := containers.New(containers.Options{Enabled: true, Owner: 42, Packages: noPackageProof,
			Passwd: func(readers.Place) ([]byte, error) { return []byte("sample:x:1001:1001::/home/sample:/bin/sh\n"), nil },
			Source: mounts.Source{
				PIDs: func() ([]int, error) { return []int{1, 2}, nil },
				Host: func(_ context.Context, fn func(contract.Input) error) error { return fn(in) },
			},
		})
		r := search.Read(in)
		confirmed := readers.Target{Slot: identity.Host, ID: "containers", Kind: "container_list", Status: r.Status, Reason: r.Reason, Skipped: r.Skipped}
		scan := Scan{Config: cfg}
		report := search.Collect(confirmed, func(p readers.Place) []readers.Target {
			prefix = "container:" + string(p.Slot) + "/"
			return scan.containerRows(ctx, reg, p, names, nil)
		})
		if report.List.Status != "read" || len(report.Slots) != 1 || attachContainers(&inv, report) != nil {
			t.Fatal("container projection")
		}
	} else {
		p := readers.Place{Slot: identity.Host, Homes: []string{toolHome}}
		if retry, err := attachReaders(&l, &inv, reg.Run(ctx, p), names, p); err != nil || retry {
			t.Fatal("host projection", err)
		}
	}
	if err := pack(&inv, nil); err != nil {
		t.Fatal(err)
	}
	encode := func(value any) []byte {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	ib, ob := encode(inv), encode(obs)
	l.Inventory, l.Observations = ref(ib), ref(ob)
	found, err := (Store{Now: stamp.Collected}).decode(cfg, stamp.Generation, encode(l), ib, ob)
	if err != nil {
		t.Fatal("sender rejected tool generation", err)
	}
	return found, prefix
}

func checkGlobalToolVersion(t *testing.T, source, version string, hidden, slot bool) {
	t.Helper()
	input := version
	if source == "composer" {
		// The v prefix is stripped by the existing Composer projection.
		input = fmt.Sprintf(`[{"name":"symfony/http-foundation","version":"v%s"}]`, version)
	}
	found, prefix := decodeGlobalTools(t, toolFiles(source, input), hidden, slot)
	doc, err := bom.Encode(found.Document)
	if err != nil || bytes.Contains(doc, []byte("registry.npmjs.org")) || bytes.Contains(doc, []byte(toolHome)) {
		t.Fatal("invalid outgoing document")
	}
	eco := source
	if strings.HasPrefix(source, "system") || strings.HasPrefix(source, "home") {
		eco = "npm"
	}
	id := prefix + "tools:" + eco
	status, skipped := "read", 0
	if !hidden && len(version) > 64 {
		status, skipped = "partial", 1
	}
	ok := false
	for _, row := range found.Targets {
		if row.ID == id {
			ok = row.Status == status && row.Skipped == skipped
		}
	}
	if !ok || len(found.Document.Components) != 2-skipped {
		t.Fatal("wrong coverage or component count", id, len(found.Document.Components))
	}
	if len(version) > 64 && bytes.Contains(doc, []byte(version)) {
		t.Fatal("overlong version in document")
	}
	var peer bool
	for _, c := range found.Document.Components {
		if c.Name == "lodash" && c.Version == "4.17.21" && c.Purl == "pkg:npm/lodash@4.17.21" {
			peer = true
			continue
		}
		if hidden && len(version) > 64 {
			version = ""
		}
		if c.Version != version || !strings.HasPrefix(c.BOMRef, id+"/") {
			t.Fatal("changed tool version or placement")
		}
		switch {
		case source == "composer":
			if c.Name != "symfony/http-foundation" || c.Purl != packagePURL("composer", c.Name, version) {
				t.Fatal("lost listed Composer package")
			}
		case hidden:
			if c.Name != "private" || c.Purl != "" {
				t.Fatal("disclosed unlisted tool")
			}
		case source == "home" || eco == "pnpm" || eco == "yarn" || eco == "bun":
			if !digestKey(c.Name) || c.Purl != "" {
				t.Fatal("disclosed personal tool without evidence")
			}
		default:
			if c.Name != "qztool" || c.Purl != packagePURL(ecosystem(eco), c.Name, version) {
				t.Fatal("lost public tool")
			}
		}
	}
	if !peer {
		t.Fatal("lost normal tool")
	}
}
