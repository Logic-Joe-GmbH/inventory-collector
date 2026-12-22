package cargo

import (
	"bytes"
	"compress/zlib"
	_ "embed"
	"encoding/binary"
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

func (f fixtureFile) ReadAll(max int64) ([]byte, error) {
	if f.Size() > max {
		return nil, contract.ErrTooLarge
	}
	data := make([]byte, f.Size())
	_, err := f.ReadAt(data, 0)
	return data, err
}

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

func checkGolden(t *testing.T, components []contract.Component, hidden bool) {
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
	want := golden
	if hidden {
		want = "private|1.2.3||person\nprivate|||person\nprivate|||person\n"
	}
	if got.String() != want {
		t.Fatal("component golden mismatch")
	}
}

func TestCargoBuildMetadata(t *testing.T) {
	in := input(nil, false)
	key, _ := in.Names.Instance("tools", in.Slot, home+"/.cargo/bin")
	for _, audit := range []bool{false, true} {
		data := `{"installs":{"demo 2.2.0+zstd.1.6.0 (` + registry + `)":{}}}`
		if audit {
			data = `{"format":2,"packages":[{"name":"demo","version":"2.2.0+zstd.1.6.0","source":"crates.io"}]}`
		}
		got := decode(in, []byte(data), key, "person", audit)
		if got.Status != "read" || len(got.Components) != 1 || got.Components[0].Version != "2.2.0+zstd.1.6.0" ||
			got.Components[0].Purl != "pkg:cargo/demo@2.2.0%2Bzstd.1.6.0" {
			t.Fatal("build metadata lost", got.Status)
		}
		for _, bad := range []string{"2.2.0+", "2.2.0+foo..bar", "2.2.0+foo+bar"} {
			if decode(in, []byte(strings.ReplaceAll(data, "2.2.0+zstd.1.6.0", bad)), key, "person", audit).Status == "read" {
				t.Fatal("invalid build")
			}
		}
		for _, name := range []string{"demo", "ripgrep"} {
			raw := strings.Replace(data, "demo", name, 1)
			hidden := decode(input(nil, true), []byte(raw), key, "person", audit)
			if len(hidden.Components) != 1 || hidden.Status != "read" {
				t.Fatal("lost opaque package")
			}
			c := hidden.Components[0]
			if c.Name != "private" || c.Version != "" || c.Purl != "" || strings.Contains(c.BOMRef, "@") {
				t.Fatal("local build suffix exposed or shortened")
			}
		}
	}
}

func TestCargoProjectedGaps(t *testing.T) {
	long := "1.0.0+" + strings.Repeat("x", 59)
	for _, audit := range []bool{false, true} {
		readVersions := func(hidden bool, versions ...string) contract.Result {
			in := input(nil, hidden)
			key, _ := in.Names.Instance("tools", in.Slot, home+"/.cargo/bin")
			var items []string
			for _, version := range versions {
				if audit {
					items = append(items, `{"name":"demo","version":"`+version+`","source":"crates.io"}`)
				} else {
					items = append(items, `"demo `+version+` (`+registry+`)":{}`)
				}
			}
			data := `{"installs":{` + strings.Join(items, ",") + `}}`
			if audit {
				data = `{"format":2,"packages":[` + strings.Join(items, ",") + `]}`
			}
			return decode(in, []byte(data), key, "person", audit)
		}
		if r := readVersions(false, long, long+"y"); r.Status != "partial" || r.Skipped != 2 || len(r.Components) != 0 {
			t.Fatal("each unrepresentable coordinate must count even without survivors")
		}
		// Both short build versions are representable in open mode. With
		// names hidden, they collapse to the same unversioned reference.
		const a, b = "111.28.2+1.1.1w", "300.3.1+3.3.1"
		if r := readVersions(false, a, b); r.Status != "read" || r.Skipped != 0 || len(r.Components) != 2 {
			t.Fatal("lost distinct build releases")
		}
		r := readVersions(true, a, b)
		if r.Status != "partial" || r.Skipped != 1 || len(r.Components) != 1 {
			t.Fatal("lost duplicate private reference gap")
		}
		c := r.Components[0]
		if c.Name != "private" || c.Version != "" || c.Purl != "" || strings.Contains(c.BOMRef, "@") {
			t.Fatal("disclosed private build release")
		}
	}
}

func TestCargoSourceBinding(t *testing.T) {
	const document = "{\"installs\":{" +
		"\"demo 1.2.3 (" + registry + ")\":{\"bins\":[\"qzmark\"],\"rustc\":\"qzmark\"}," +
		"\"qzmark 2.0.0 (sparse+https://index.crates.io/)\":{}," +
		"\"demo 2.0.0 (git+https://qzmark.invalid/repo)\":{}}}"
	for _, hidden := range []bool{false, true} {
		v := &fixture{files: map[string]string{home + "/.cargo/.crates2.json": document}}
		got := Slot().Read(input(v, hidden))
		checkGolden(t, got.Components, hidden)
		bait(t, got)
		if len(v.opens) != 1 || v.opens[0] != home+"/.cargo/.crates2.json" || got.Status != "read" ||
			len(got.Components) != 3 || !strings.HasSuffix(got.Components[0].BOMRef, "@1.2.3") {
			t.Fatal("manifest evidence", got.Status, len(got.Components))
		}
		for _, c := range got.Components[1:] {
			if c.Name != "private" || c.Purl != "" || c.Version != "" {
				t.Fatal("unbound source")
			}
		}
		v.fail = true
		if got := read(input(v, hidden)); got.Status == "read" || len(got.Components) != 0 {
			t.Fatal("close")
		}
	}
}

func TestCargoBoundsAndConflicts(t *testing.T) {
	in := input(nil, false)
	key, _ := in.Names.Instance("tools", in.Slot, home+"/.cargo/bin")
	for _, data := range []string{"", "{", "{}", "{\"installs\":{},\"version\":9}", "{\"installs\":{},\"installs\":{}}",
		"{\"installs\":{\"demo 1.0\":{}}}", strings.Repeat("[", 33) + strings.Repeat("]", 33), strings.Repeat(" ", maxJSON+1)} {
		r := decode(in, []byte(data), key, "person", false)
		if r.Status == "read" || r.Skipped == 0 || len(r.Components) > 0 {
			t.Fatal("gap")
		}
	}
	data := "{\"installs\":{\"demo 1.0.0 (" + registry + ")\":{},\"demo 1.0.0 (git+qzmark)\":{}}}"
	r := decode(in, []byte(data), key, "person", false)
	if len(r.Components) != 1 || r.Components[0].Name != "private" {
		t.Fatal("conflicting provenance")
	}
}

func elf(t *testing.T, data string) []byte {
	t.Helper()
	var compressed bytes.Buffer
	w := zlib.NewWriter(&compressed)
	if _, err := w.Write([]byte(data)); err != nil || w.Close() != nil {
		t.Fatal("zlib")
	}
	h := make([]byte, 288)
	copy(h, "\x7fELF\x02\x01\x01")
	u := binary.LittleEndian
	u.PutUint64(h[40:], 64)
	u.PutUint16(h[58:], 64)
	u.PutUint16(h[60:], 3)
	u.PutUint16(h[62:], 1)
	u.PutUint32(h[132:], 3)
	u.PutUint64(h[152:], 256)
	u.PutUint64(h[160:], 32)
	copy(h[256:], "\x00.dep-v0\x00")
	u.PutUint32(h[192:], 1)
	u.PutUint32(h[196:], 1)
	u.PutUint64(h[216:], 288)
	u.PutUint64(h[224:], uint64(compressed.Len()))
	return append(h, compressed.Bytes()...)
}

func TestDepV0(t *testing.T) {
	const audit = "{\"format\":2,\"packages\":[{\"name\":\"demo\",\"version\":\"1.0.0\",\"source\":\"crates.io\"}," +
		"{\"name\":\"qzmark\",\"version\":\"1.0.0\",\"source\":\"local\",\"root\":true}]}"
	for _, hidden := range []bool{false, true} {
		in := input(nil, hidden)
		key, _ := in.Names.Instance("programs", in.Slot, "/opt/qzmark")
		parse := func(data []byte) contract.Result {
			return Parse(in, fixtureFile{Reader: bytes.NewReader(data)}, key, "system")
		}
		data := elf(t, audit)
		for _, place := range []string{"system", "person", "opt", "local", "tmp", "container", "other"} {
			got := Parse(in, fixtureFile{Reader: bytes.NewReader(data)}, key, place)
			if place == "other" {
				if got.Status != "invalid" || len(got.Components) != 0 {
					t.Fatal("unknown place")
				}
			} else if got.Status != "read" || len(got.Components) == 0 || got.Components[0].Properties[1].Value != place {
				t.Fatal("missing place", place)
			}
		}
		r := parse(data)
		bait(t, r)
		wantName, wantPURL := "demo", "pkg:cargo/demo@1.0.0"
		if hidden {
			wantName, wantPURL = "private", ""
		}
		if r.Status != "read" || len(r.Components) != 2 || r.Components[0].Name != wantName ||
			r.Components[0].Purl != wantPURL || r.Components[0].Version != "1.0.0" ||
			r.Components[1].Name != "private" {
			t.Fatal("audit", r.Status)
		}
		for _, broken := range [][]byte{data[:80], data[:len(data)-1], elf(t, ""), elf(t, "{}"),
			elf(t, strings.Replace(audit, ":2", ":999", 1)), bytes.Replace(data, []byte(".dep-v0"), []byte(".dep-v9"), 1)} {
			if got := parse(broken); got.Status == "read" || got.Skipped == 0 || len(got.Components) > 0 {
				t.Fatal("invalid audit data")
			}
		}
		if got := parse(elf(t, strings.Repeat("x", 1<<20))); got.Status != "truncated" || got.Skipped != 1 {
			t.Fatal("compression")
		}
	}
}
