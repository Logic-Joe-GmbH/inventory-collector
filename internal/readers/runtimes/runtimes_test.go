package runtimes

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type meter struct{}

func (meter) Active() bool         { return true }
func (meter) Reserve(n int64) bool { return n >= 0 && n <= 128<<20 }
func (meter) Release(int64)        {}

type fixtureFile struct {
	*bytes.Reader
	resolved string
	ino      uint64
}

func (f fixtureFile) Info() fsaccess.Info {
	return fsaccess.Info{Size: f.Size(), Dev: 1, Ino: f.ino}
}

func (f fixtureFile) Resolved() string { return f.resolved }

type fixture struct {
	contract.View
	files map[string]string
	dirs  map[string][]string
	opens []string
	fail  bool
}

func (v *fixture) Stat(p string) (fsaccess.Info, error) {
	if p == "/opt/a/sbin/php-fpm" {
		return fsaccess.Info{Dev: 1, Ino: 777}, nil
	}
	if strings.HasSuffix(p, "/bin/node") {
		return fsaccess.Info{Dev: 1, Ino: 1000 + uint64(len(v.opens))}, nil
	}
	return fsaccess.Info{}, contract.ErrNotExist
}

func (v *fixture) ReadDir(dir string) ([]string, error) {
	v.opens = append(v.opens, dir)
	return v.dirs[dir], nil
}

func (v *fixture) WithFile(p string, _ contract.Limits, read func(contract.File) error) error {
	v.opens = append(v.opens, p)
	data, ok := v.files[p]
	if !ok {
		return contract.ErrNotExist
	}
	err := read(fixtureFile{bytes.NewReader([]byte(data)), p, uint64(len(v.opens))})
	if v.fail {
		return contract.ErrUnreadable
	}
	return err
}

type redirected struct {
	*fixture
	dest string
}

func (v redirected) WithFile(p string, _ contract.Limits, read func(contract.File) error) error {
	if p != "/usr/local/include/node/node_version.h" {
		return contract.ErrNotExist
	}
	return read(fixtureFile{bytes.NewReader([]byte(node)), v.dest, 42})
}

func TestResolvedPlace(t *testing.T) {
	for prefix, want := range map[string]string{
		"/usr/local": "local", "/opt/demo": "opt", home: "person", home + "-other": "system", "/tmp": "tmp",
	} {
		for _, container := range []bool{false, true} {
			v := &fixture{dirs: map[string][]string{"/usr/local/bin": {"demo"}}}
			in := input(v, true)
			in.Files = redirected{v, prefix + "/include/node/node_version.h"}
			if container {
				in.Slot = identity.SlotKey(strings.Repeat("a", 64))
				want = "container"
			}
			out := read(in)
			if len(out.Unproven) != 1 || out.Unproven[0].Component.Properties[1].Value != want {
				t.Fatal("wrong resolved place", want, out.Status)
			}
			for _, child := range out.Unproven[0].Component.Components {
				if child.Properties[1].Value != want {
					t.Fatal("wrong child place")
				}
			}
		}
	}
}

const home = "/home/qzmark"

func input(v *fixture, hidden bool) contract.Input {
	names, _ := identity.New(bytes.Repeat([]byte{7}, 32), identity.Options{NoNames: hidden, Homes: []string{home}})
	return contract.Input{Files: v, Names: names, Slot: identity.Host, Budget: meter{}, Homes: []string{home}}
}

func bait(t *testing.T, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil || strings.Contains(string(data), "qzmark") {
		t.Fatal("unexpected output")
	}
}

//go:embed testdata/components.golden
var golden string

func checkGolden(t *testing.T, components []contract.Component) {
	t.Helper()
	var got strings.Builder
	for _, c := range components {
		place := ""
		for _, p := range c.Properties {
			if p.Name == "secmon:install-place" {
				place = p.Value
			}
		}
		got.WriteString(c.Name + "|" + c.Version + "|" + c.Purl + "|" + place + "\n")
	}
	if got.String() != golden {
		t.Fatal("component golden mismatch")
	}
}

const (
	php  = "#define PHP_VERSION \"8.6.1RC1\"\n#define PHP_MAJOR_VERSION 8\n"
	node = "#define NODE_MAJOR_VERSION 27\n#define NODE_MINOR_VERSION 0\n#define NODE_PATCH_VERSION 0\n#define NODE_TAG qzmark\n"
	py   = "#define PY_VERSION              \"3.16.0a3\"\n"
	jdk  = "IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"25.0.5.1\"\nMODULES=\"qzmark\"\n"
)

func TestHeaders(t *testing.T) {
	for _, tc := range []struct {
		kind, data, name, version string
	}{
		{"php", php, "php", "8.6.1RC1"}, {"python", py, "python", "3.16.0a3"},
		{"nodejs", node, "nodejs", "27.0.0"}, {"jdk", jdk, "temurin", "25.0.5.1"},
		{"jdk", "JAVA_VERSION=\"1.8.0_514\"\nIMPLEMENTOR=\"Eclipse Adoptium\"", "temurin", "1.8.0_514"},
		{"jdk", "JAVA_VERSION=\"21.0.13.1\"\nIMPLEMENTOR=\"Red Hat, Inc.\"", "openjdk", "21.0.13.1"},
	} {
		got := parse(tc.kind, tc.data)
		if got.name != tc.name || got.version != tc.version {
			t.Error(tc.kind)
		}
		for _, bad := range []string{"", tc.data[:10], "unknown", tc.data + tc.data, strings.ReplaceAll(tc.data, tc.version, "qzmark")} {
			if bad != tc.data && parse(tc.kind, bad).name != "" {
				t.Error("unsafe literal accepted", tc.kind)
			}
		}
	}
	if parse("php", php+"#define PHP_MINOR_VERSION 7").name != "" ||
		parse("nodejs", strings.Replace(node, "27", "(26+1)", 1)).name != "" {
		t.Fatal("inconsistent or evaluated macro")
	}
}

func TestPrefixesNVMAndOwnership(t *testing.T) {
	nvm := home + "/.nvm/versions/node"
	pyenv := home + "/.pyenv/versions"
	v := &fixture{
		dirs: map[string][]string{
			"/opt": {"a", "b", "java"}, "/opt/java": {"openjdk"}, nvm: {"v1", "v2"},
			pyenv: {"dev"}, pyenv + "/dev/include": {"python3.16"},
		},
		files: map[string]string{
			"/opt/a/include/php/main/php_version.h":        php,
			"/opt/b/include/php/main/php_version.h":        php,
			"/opt/java/openjdk/release":                    jdk,
			nvm + "/v1/include/node/node_version.h":        node,
			nvm + "/v2/include/node/node_version.h":        node,
			pyenv + "/dev/include/python3.16/patchlevel.h": py,
		},
	}
	var first string
	for _, hidden := range []bool{false, true} {
		got := Slot().Read(input(v, hidden))
		if got.Status != "read" || len(got.Components) != 0 || len(got.Unproven) != 6 || len(got.Owners) != 9 ||
			got.Owners[1].Inode != 777 || got.Owners[1].Instance != got.Owners[0].Instance {
			t.Fatal("not held for ownership check", got.Status, len(got.Unproven))
		}
		seen := map[string]bool{}
		if !hidden {
			var values []contract.Component
			for _, pending := range got.Unproven {
				values = append(values, pending.Component)
			}
			checkGolden(t, values)
		}
		for _, u := range got.Unproven {
			bait(t, u.Component)
			props := u.Component.Properties
			if u.Device != 1 || u.Inode == 0 || len(u.Paths) < 1 || v.files[u.Paths[0]] == "" ||
				len(props) != 2 || seen[props[0].Value] || (props[1].Value == "person") != strings.HasPrefix(u.Paths[0], home) {
				t.Fatal("identity or ownership evidence lost")
			}
			seen[props[0].Value] = true
		}
		ref := got.Unproven[0].Component.BOMRef
		if first != "" && first != ref {
			t.Fatal("update changed instance")
		}
		first = ref
		v.files["/opt/a/include/php/main/php_version.h"] = "#define PHP_VERSION \"8.6.2\""
	}
	for _, p := range v.opens {
		if p == home || strings.HasSuffix(p, "/bin/node") {
			t.Fatal("unexpected access")
		}
	}
}

func TestBoundsAndClose(t *testing.T) {
	for _, pair := range [][2]string{
		{"/usr/local/include/php/main/php_version.h", php}, {"/usr/local/include/node/node_version.h", node},
		{"/usr/local/include/python3.16/patchlevel.h", py}, {"/opt/jdk/release", jdk},
	} {
		v := &fixture{dirs: map[string][]string{"/opt": {"jdk"}, "/usr/local/include": {"python3.16"}}}
		for _, tc := range []struct {
			data, status string
			fail         bool
		}{
			{"", "unsupported", false}, {"unknown", "unsupported", false},
			{strings.Repeat(" ", 8192) + pair[1], "truncated", false}, {pair[1], "partial", true},
		} {
			v.files, v.fail = map[string]string{pair[0]: tc.data}, tc.fail
			r := read(input(v, false))
			if r.Status != tc.status || r.Skipped == 0 || len(r.Unproven) != 0 {
				t.Fatal("wrong gap", r.Status)
			}
		}
	}
}
