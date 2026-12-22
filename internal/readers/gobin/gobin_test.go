package gobin

import (
	"bytes"
	"debug/buildinfo"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"runtime/debug"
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
	if p != "/usr/local/bin/demo" {
		return contract.ErrNotExist
	}
	return read(fixtureFile{bytes.NewReader([]byte(executable())), v.dest, 42})
}

func TestResolvedPlace(t *testing.T) {
	for prefix, want := range map[string]string{
		"/usr/local": "local", "/opt/demo": "opt", home: "person", home + "-other": "system", "/tmp": "tmp",
	} {
		for _, container := range []bool{false, true} {
			v := &fixture{dirs: map[string][]string{"/usr/local/bin": {"demo"}}}
			in := input(v, true)
			in.Files = redirected{v, prefix + "/bin/demo"}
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

func TestGoEvidenceAndBait(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		in := input(nil, hidden)
		key, _ := in.Names.Instance("go_binaries", in.Slot, home+"/go/bin/qzmark")
		info := &buildinfo.BuildInfo{
			GoVersion: "go1.27.5", Path: "qzmark/main",
			Main: debug.Module{Path: "golang.org/x/net", Version: "(devel)", Sum: "qzmark"},
			Deps: []*debug.Module{
				{Path: "golang.org/x/sys", Version: "v0.1.0", Sum: "h1:qzmark"},
				{Path: "golang.org/x/qzmark", Version: "v1.0.0", Sum: "h1:qzmark"},
				{Path: "golang.org/x/text", Version: "v2.0.0+incompatible"},
				{Path: "golang.org/x/crypto", Version: "v1.0.0", Sum: "h1:qzmark", Replace: &debug.Module{Path: home}},
			},
			Settings: []debug.BuildSetting{{Key: "-ldflags", Value: "qzmark"}, {Key: "vcs.revision", Value: "qzmark"}},
		}
		r := components(in, info, key, "person")
		checkGolden(t, r.Components)
		bait(t, r)
		if r.Status != "read" || len(r.Components) != 6 || r.Components[0].Purl != "pkg:golang/stdlib@1.27.5" ||
			r.Components[2].Purl != "pkg:golang/golang.org/x/sys@v0.1.0" ||
			r.Components[4].Purl != "pkg:golang/golang.org/x/text@v2.0.0%2Bincompatible" {
			t.Fatal("public evidence")
		}
		for _, i := range []int{1, 3, 5} {
			c := r.Components[i]
			if c.Name != "private" || c.Purl != "" || c.Version != "" || c.Properties[1].Value != "person" {
				t.Fatal("private evidence", i)
			}
		}
	}
}

// A synthetic ELF64 with a writable load segment and inline Go build info.
func executable() string {
	h := make([]byte, 512)
	copy(h, "\x7fELF\x02\x01\x01")
	u := binary.LittleEndian
	u.PutUint16(h[16:], 2)
	u.PutUint16(h[18:], 62)
	u.PutUint32(h[20:], 1)
	u.PutUint64(h[32:], 64)
	u.PutUint64(h[40:], 128)
	u.PutUint16(h[52:], 64)
	u.PutUint16(h[54:], 56)
	u.PutUint16(h[56:], 1)
	u.PutUint16(h[58:], 64)
	u.PutUint16(h[60:], 3)
	u.PutUint16(h[62:], 1)
	u.PutUint32(h[64:], 1)
	u.PutUint32(h[68:], 6)
	u.PutUint64(h[72:], 512)
	u.PutUint64(h[80:], 4096)
	names := "\x00.shstrtab\x00.go.buildinfo\x00"
	copy(h[320:], names)
	u.PutUint32(h[192:], 1)
	u.PutUint32(h[196:], 3)
	u.PutUint64(h[216:], 320)
	u.PutUint64(h[224:], uint64(len(names)))
	u.PutUint32(h[256:], 11)
	u.PutUint32(h[260:], 1)
	u.PutUint64(h[264:], 3)
	u.PutUint64(h[272:], 4096)
	u.PutUint64(h[280:], 512)
	mod := strings.Repeat("x", 16) + "path\tqzmark\nmod\tqzmark.invalid/main\t(devel)\t\nbuild\t-ldflags=qzmark\n" + strings.Repeat("x", 16)
	info := make([]byte, 32)
	copy(info, "\xff Go buildinf:\x08\x02")
	for _, text := range []string{"go1.27.5", mod} {
		info = binary.AppendUvarint(info, uint64(len(text)))
		info = append(info, text...)
	}
	info = append(info, make([]byte, 1024)...)
	u.PutUint64(h[288:], uint64(len(info)))
	u.PutUint64(h[96:], uint64(len(info)))
	u.PutUint64(h[104:], uint64(len(info)))
	return string(append(h, info...))
}

func TestGoBinary(t *testing.T) {
	v := &fixture{dirs: map[string][]string{"/usr/local/bin": {"qzmark"}}, files: map[string]string{"/usr/local/bin/qzmark": executable()}}
	for _, hidden := range []bool{false, true} {
		got := Slot().Read(input(v, hidden))
		if got.Status != "read" || len(got.Components) != 0 || len(got.Unproven) != 1 || len(got.Owners) != 1 {
			t.Fatal("program ownership", got.Status, len(got.Unproven))
		}
		for _, u := range got.Unproven {
			bait(t, u.Component)
			children := u.Component.Components
			if len(children) != 2 || children[0].BOMRef == children[1].BOMRef || u.Component.BOMRef == children[0].BOMRef {
				t.Fatal("program lost dependencies")
			}
		}
	}
	v.fail = true
	if got := read(input(v, false)); got.Status == "read" || len(got.Unproven) != 0 {
		t.Fatal("close")
	}
}

type huge struct{ fixtureFile }

func (huge) Info() fsaccess.Info { return fsaccess.Info{Size: 512<<20 + 1} }

func TestProgramPlaces(t *testing.T) {
	in := input(nil, false)
	key, _ := in.Names.Instance("programs", in.Slot, "/opt/qzmark")
	for _, place := range []string{"system", "person", "opt", "local", "tmp", "container", "other"} {
		f := fixtureFile{Reader: bytes.NewReader([]byte(executable()))}
		got := Parse(in, f, key, place)
		if place == "other" {
			if got.Status != "invalid" || len(got.Components) != 0 {
				t.Fatal("unknown place")
			}
		} else if got.Status != "read" || len(got.Components) == 0 || got.Components[0].Properties[1].Value != place {
			t.Fatal("missing place", place)
		}
	}
}

func TestELFLimits(t *testing.T) {
	in := input(nil, true)
	key, _ := in.Names.Instance("go_binaries", in.Slot, "/bin/synthetic")
	for _, tc := range []struct{ data, status string }{
		{"", "absent"}, {"#!/bin/sh\n", "absent"}, {"\x7fELF", "unsupported"},
		{"\x7fELF" + strings.Repeat("\xff", 60), "unsupported"},
	} {
		f := fixtureFile{Reader: bytes.NewReader([]byte(tc.data))}
		if r := Parse(in, f, key, "system"); r.Status != tc.status || len(r.Components) != 0 {
			t.Fatal(r.Status)
		}
	}
	if r := Parse(in, huge{}, key, "system"); r.Status != "truncated" || r.Skipped != 1 {
		t.Fatal("size")
	}
}
