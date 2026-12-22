package jslock

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type meter struct{ blocked bool }

func (m meter) Active() bool       { return !m.blocked }
func (m meter) Reserve(int64) bool { return !m.blocked }
func (m meter) Release(int64)      {}

type file struct {
	*strings.Reader
	name  string
	size  int64
	links uint64
}

func (f file) Resolved() string { return f.name }
func (f file) ReadAll(max int64) ([]byte, error) {
	if f.size > max {
		return nil, contract.ErrTooLarge
	}
	b := make([]byte, f.size)
	n, err := f.Read(b)
	if n != len(b) {
		return nil, contract.ErrUnreadable
	}
	if n == 0 {
		return nil, nil
	}
	return b, err
}
func (f file) Info() fsaccess.Info {
	return fsaccess.Info{Size: f.size, Nlink: f.links, Dev: 1, Ino: 2}
}

func sample(name, data string) file {
	return file{strings.NewReader(data), name, int64(len(data)), 1}
}

type view struct {
	contract.View
	files               map[string]string
	dirs                map[string][]string
	opened, listed      []string
	broken, hard, alias string
}

func (v *view) ReadDir(p string) ([]string, error) {
	v.listed = append(v.listed, p)
	if names, ok := v.dirs[p]; ok {
		return names, nil
	}
	return nil, contract.ErrNotExist
}

func (v *view) WithFile(p string, _ contract.Limits, fn func(contract.File) error) error {
	v.opened = append(v.opened, p)
	data, ok := v.files[p]
	if !ok {
		return contract.ErrNotExist
	}
	f := sample(p, data)
	if p == v.hard {
		f.links = 2
	}
	if p == v.alias {
		f.name = "/other/unauthorized"
	}
	err := fn(f)
	if p == v.broken {
		return contract.ErrUnreadable
	}
	return err
}

func input(t *testing.T, v *view, hidden bool) contract.Input {
	t.Helper()
	p, err := identity.New(bytes.Repeat([]byte{7}, 32), identity.Options{NoNames: hidden})
	if err != nil {
		t.Fatal("policy")
	}
	return contract.Input{Files: v, Names: p, Budget: meter{}, Application: "/app", Slot: identity.Host}
}

func clean(t *testing.T, result contract.Result) {
	t.Helper()
	data, err := json.Marshal(result)
	if err != nil || bytes.Contains(data, []byte("BAIT")) || bytes.Contains(data, []byte("https:")) || bytes.Contains(data, []byte("/app/")) {
		t.Fatal("unexpected disclosure")
	}
}

const berry = "# generated\n__metadata:\n  version: 8\n  cacheKey: 10\n\"@scope/sample@npm:^1\":\n  version: 1.2.3\n  resolution: \"@scope/sample@npm:1.2.3\"\n  dependencies:\n    dep: \"npm:^4\"\n  checksum: BAIT\n"
const classic = "# yarn lockfile v1\n\n\"sample@^1\", sample@~1:\n  version \"1.2.3\"\n  resolved \"https://BAIT.invalid/x\"\n  dependencies:\n    dep \"^4\"\n"
const bun = `{"lockfileVersion":1,"packages":{"sample":["sample@1.2.3","https://BAIT.invalid/,]",{},],},}`
const composer = `{"packages":[{"name":"vendor/sample","version":"v1.2.3","type":"plugin","extra":{"installer-name":"BAIT"},"dist":{"url":"https://BAIT.invalid"},"source":{"url":"BAIT"}}]}`
const npm = `{"lockfileVersion":3,"packages":{"node_modules/sample":{"version":"1.2.3","resolved":"https://registry.npmjs.org/sample/-/sample-1.2.3.tgz","_resolved":"BAIT"}}}`
const pnpm = "lockfileVersion: '9.0'\npackages:\n  'sample@1.2.3':\n    resolution: {tarball: 'https://BAIT.invalid'}\n"

func TestSkipCovered(t *testing.T) {
	v := &view{}
	in := input(t, v, false)
	in.Covered = []string{"package-lock.json", "pnpm-lock.yaml", "composer.lock"}
	read(in)
	if len(v.opened) != len(Slot().Files)-5 {
		t.Fatal("unexpected manifest count")
	}
	for _, name := range v.opened {
		for _, covered := range in.Covered {
			if name == "/app/"+covered {
				t.Fatal("covered file opened")
			}
		}
	}
}

func TestApplicationFormats(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{"yarn.lock", berry}, {"yarn.lock", classic}, {"bun.lock", bun},
		{"vendor/composer/installed.json", composer}, {"composer.lock", composer},
		{"pnpm-lock.yaml", pnpm}, {"node_modules/.package-lock.json", npm}, {"package-lock.json", npm},
	} {
		b := Parse(sample("", tc.data), meter{}, pathBase(tc.name))
		if b.Status != "read" || len(b.Entries) != 1 {
			t.Fatalf("%s status %s", tc.name, b.Status)
		}
		p := b.Entries[0]
		if tc.name == "yarn.lock" && (len(p.Dependencies) != 1 || p.Dependencies[0] != "dep") {
			t.Error("lost dependency")
		}
		if tc.data == composer && (p.Kind != "plugin" || p.Installer != "BAIT") {
			t.Error("missing local composer metadata")
		}
		for _, hidden := range []bool{false, true} {
			v := &view{files: map[string]string{"/app/" + tc.name: tc.data}}
			r := Slot().Read(input(t, v, hidden))
			clean(t, r)
			if r.Status != "read" || len(r.Components) != 1 || len(v.listed) != 0 {
				t.Fatalf("%s status %s", tc.name, r.Status)
			}
			c := r.Components[0]
			if tc.data == npm && !hidden {
				if c.Purl != "pkg:npm/sample@1.2.3" || c.Name != "sample" || c.Version != "1.2.3" {
					t.Error("missing public npm coordinate")
				}
			} else if hidden && (c.Purl != "" || c.Version == "" || c.Name != "private") {
				t.Error("private coordinate disclosed")
			} else if !hidden {
				want := "pkg:npm/sample"
				switch tc.data {
				case berry:
					want = "pkg:npm/%40scope/sample@1.2.3"
				case composer:
					want = "pkg:composer/vendor/sample@1.2.3"
				default:
					if c.Version != "" || len(c.Properties) != 2 || c.Properties[1].Name != "secmon:unresolved-version" || c.Properties[1].Value != "1.2.3" {
						t.Error("version from non-registry")
					}
				}
				if c.Purl != want {
					t.Error("wrong application coordinate", tc.name)
				}
			}
		}
	}
}

func pathBase(s string) string { return s[strings.LastIndexByte(s, '/')+1:] }

func TestJSONDepth(t *testing.T) {
	data := strings.Repeat("[", 33) + strings.Repeat("]", 33)
	if Parse(sample("", data), meter{}, "bun.lock").Status != "truncated" {
		t.Error("depth bound")
	}
}

func TestFormatGaps(t *testing.T) {
	for _, name := range []string{"package.json", "package-lock.json", ".package-lock.json", "bun.lock", "yarn.lock", "pnpm-lock.yaml", "installed.json", "composer.lock"} {
		for _, data := range []string{"", "{", "unknown syntax"} {
			if Parse(sample("", data), meter{}, name).Status != "partial" {
				t.Errorf("incomplete %s", name)
			}
		}
		f := sample("", "")
		f.size = maxFile + 1
		if Parse(f, meter{}, name).Status != "truncated" {
			t.Errorf("oversize %s", name)
		}
	}
	for name, data := range map[string]string{
		"bun.lockb": "opaque", "yarn.lock": "__metadata:\n  version: 999", "pnpm-lock.yaml": "lockfileVersion: 999",
		"bun.lock": `{"lockfileVersion":99}`, ".package-lock.json": `{"lockfileVersion":99}`,
		"installed.json": `{"lockfileVersion":99}`, "composer.lock": `{"lockfileVersion":99}`,
	} {
		if Parse(sample("", data), meter{}, name).Status != "unsupported" {
			t.Errorf("unknown version %s", name)
		}
	}
	for _, data := range []string{bun[:len(bun)-1], `{"lockfileVersion":1,"packages":{,}}`, `{"lockfileVersion":1,"packages":{},"packages":{}}`} {
		if Parse(sample("", data), meter{}, "bun.lock").Status != "partial" {
			t.Error("invalid bun syntax accepted")
		}
	}
}

func TestBuildMetadataAndDirectSources(t *testing.T) {
	for _, tc := range []struct{ file, data, purl string }{
		{"package-lock.json", strings.ReplaceAll(npm, "1.2.3", "1.2.3+build.2"), "pkg:npm/sample@1.2.3%2Bbuild.2"},
		{"composer.lock", strings.ReplaceAll(composer, "1.2.3", "1.2.3+build.2"), "pkg:composer/vendor/sample@1.2.3%2Bbuild.2"},
		{"composer.lock", strings.ReplaceAll(composer, "v1.2.3", "dev-next"), "pkg:composer/vendor/sample"},
		{"package-lock.json", strings.ReplaceAll(npm, "https://registry.npmjs.org", "git+https://BAIT@invalid"), "pkg:npm/sample"},
		{"yarn.lock", strings.ReplaceAll(berry, "@npm:1.2.3", "@file:../BAIT"), "pkg:npm/%40scope/sample"},
		{"pnpm-lock.yaml", strings.ReplaceAll(pnpm, "https://BAIT.invalid", "https://registry.npmjs.org/sample/-/sample-1.2.3.tgz"), "pkg:npm/sample@1.2.3"},
	} {
		v := &view{files: map[string]string{"/app/" + tc.file: tc.data}}
		out := read(input(t, v, false))
		clean(t, out)
		if out.Status != "read" || len(out.Components) != 1 || out.Components[0].Purl != tc.purl {
			t.Error("wrong version projection", tc.file, out.Status)
		}
	}
}

func TestPrivateVersionGrammar(t *testing.T) {
	for _, v := range []string{"0", "1.2.3.4", "1alpha2", "1-beta.3", "1.RC-4", "1pre5", "1-preview6", "1.dev7", "1-canary.8", "1-next9", "1patch10", "1p11", strings.Repeat("1", 64)} {
		if !contract.ValidPrivateVersion(v) {
			t.Errorf("rejected private release %q", v)
		}
	}
	for _, v := range []string{"", "dev-privatebait", "v1", "1.0-dev", "1.rc.1.privatebait", "1-rc1\n", "1.0+2", "1!2.3", strings.Repeat("1", 65)} {
		if contract.ValidPrivateVersion(v) {
			t.Errorf("allowed private identifier %q", v)
		}
	}
}

func TestPrivatePackageVersions(t *testing.T) {
	for _, tc := range []struct {
		file, data, name, purl, version string
		listed, unresolved, allowed     bool
	}{
		{"composer.lock", composer, "symfony/http-foundation", "pkg:composer/symfony/http-foundation", "dev-privatebait", true, true, false},
		{"composer.lock", composer, "vendor/sample", "pkg:composer/vendor/sample", "dev-privatebait", false, true, false},
		{"package-lock.json", npm, "lodash", "pkg:npm/lodash", "1.2.3+privatebait", true, false, false},
		{"package-lock.json", npm, "sample", "pkg:npm/sample", "1.2.3-privatebait", false, false, false},
		{"package-lock.json", npm, "lodash", "pkg:npm/lodash", "1.2.3-rc.2", true, false, true},
		{"package-lock.json", npm, "sample", "pkg:npm/sample", "1.2.3-next.2", false, false, true},
	} {
		lock := strings.NewReplacer("vendor/sample", tc.name, "sample", tc.name, "v1.2.3", tc.version, "1.2.3", tc.version).Replace(tc.data)
		var ref string
		for _, hidden := range []bool{false, true} {
			r := application(t, tc.file, lock, hidden)
			if r.Status != "read" || len(r.Components) != 1 {
				t.Fatalf("%s: lost installation", tc.version)
			}
			c := r.Components[0]
			name, v, purl := tc.name, tc.version, tc.purl
			if hidden && !tc.allowed {
				v = ""
			}
			if hidden && !tc.listed {
				name, purl = "private", ""
			}
			if tc.unresolved && v != "" {
				if len(c.Properties) != 2 || c.Properties[1] != (contract.Property{Name: "secmon:unresolved-version", Value: v}) {
					t.Errorf("%s: missing original unresolved version", tc.version)
				}
				v = ""
			} else if len(c.Properties) != 1 {
				t.Errorf("%s: unexpected property", tc.version)
			}
			if purl != "" && v != "" {
				purl += "@" + strings.ReplaceAll(v, "+", "%2B")
			}
			if c.Name != name || c.Purl != purl || c.Version != v || c.BOMRef == "" || strings.Contains(c.BOMRef, "privatebait") || hidden && c.BOMRef != ref {
				t.Errorf("%s hidden=%t: wrong coordinate or key", tc.version, hidden)
			}
			ref = c.BOMRef
		}
	}
}

func TestConflictsAndClose(t *testing.T) {
	const hidden = "/app/node_modules/.package-lock.json"
	v := &view{files: map[string]string{"/app/package-lock.json": npm, hidden: strings.ReplaceAll(npm, "npmjs.org", "npmjs.org.BAIT")}}
	r := read(input(t, v, true))
	clean(t, r)
	if len(r.Components) != 1 || r.Components[0].Purl != "" {
		t.Error("conflicting provenance")
	}
	v.broken = "/app/package-lock.json"
	r = read(input(t, v, false))
	if r.Status != "unreadable" || len(r.Components) != 0 {
		t.Error("accepted failed close")
	}
	if read(input(t, &view{}, false)).Status != "absent" {
		t.Error("missing source")
	}
}
