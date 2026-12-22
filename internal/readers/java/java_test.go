package java

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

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
	pomName = "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties"
	pomData = "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\nsource.url=qzmark"
	mf      = "META-INF/MANIFEST.MF"
)

func pack(t *testing.T, pairs ...string) string {
	t.Helper()
	var data bytes.Buffer
	w := zip.NewWriter(&data)
	for i := 0; i < len(pairs); i += 2 {
		file, err := w.Create(pairs[i])
		if err != nil {
			t.Fatal("create")
		}
		if _, err := file.Write([]byte(pairs[i+1])); err != nil {
			t.Fatal("write")
		}
	}
	if w.Close() != nil {
		t.Fatal("close")
	}
	return data.String()
}

func run(t *testing.T, data string, fail bool) contract.Result {
	t.Helper()
	v := &fixture{
		dirs:  map[string][]string{"/opt": {"qzmark"}, "/opt/qzmark/webapps": {"a.war", "credentials"}},
		files: map[string]string{"/opt/qzmark/webapps/a.war": data}, fail: fail,
	}
	var got contract.Result
	for _, hidden := range []bool{false, true} {
		got = Slot().Read(input(v, hidden))
		bait(t, got)
	}
	for _, name := range v.opens {
		if strings.HasSuffix(name, "credentials") {
			t.Fatal("forbidden file")
		}
	}
	return got
}

func TestWarLog4j(t *testing.T) {
	jar := pack(t, pomName, pomData, mf, "Built-By: qzmark")
	data := pack(t, "WEB-INF/lib/a.jar", jar, "WEB-INF/lib/b.jar", jar)
	got := run(t, data, false)
	if got.Status != "read" || len(got.Components) != 2 {
		t.Fatal(got.Status, len(got.Components))
	}
	checkGolden(t, got.Components)
	for i, entry := range []string{"WEB-INF/lib/a.jar", "WEB-INF/lib/b.jar"} {
		key, _ := input(nil, false).Names.Instance("java", identity.Host, "/opt/qzmark/webapps/a.war", entry)
		c := got.Components[i]
		if c.Purl != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" || c.Properties[0].Value != string(key) {
			t.Fatal("coordinate or chain lost")
		}
	}
	if failed := run(t, data, true); failed.Status == "read" || len(failed.Components) != 0 {
		t.Fatal("close")
	}
}

func TestDepth(t *testing.T) {
	data := pack(t, pomName, pomData)
	for depth := 1; depth <= 4; depth++ {
		data = pack(t, "inner.ear", data)
		got := run(t, data, false)
		if depth < 4 && (got.Status != "read" || len(got.Components) != 1) ||
			depth == 4 && (got.Status != "truncated" || got.Skipped != 1 || len(got.Components) != 0) {
			t.Fatal("depth", depth, got.Status)
		}
	}
}

func TestBombAndBounds(t *testing.T) {
	valid := pack(t, pomName, pomData)
	for _, data := range []string{
		pack(t, "bomb.jar", strings.Repeat("x", 1<<20)),
		pack(t, "a.txt", "a"), pack(t),
	} {
		if r := run(t, data, false); r.Status != "truncated" || r.Skipped == 0 || len(r.Components) > 0 {
			t.Fatal("missing limit", r.Status)
		}
	}
	for _, data := range []string{
		"", "not zip", valid[:len(valid)-1], strings.Replace(valid, "PK\x01\x02", "xxyy", 1),
		pack(t, "/"+pomName, pomData, "../"+pomName, pomData, pomName, pomData, pomName, pomData),
		pack(t, pomName, "groupId=bad\nversion=unknown"),
	} {
		if r := run(t, data, false); r.Status == "read" || r.Skipped == 0 || len(r.Components) > 0 {
			t.Fatal("invalid archive")
		}
	}
	for _, all := range []totals{{entries: 100000, bytes: maxRead}, {bytes: 1}} {
		if _, err := directory(strings.NewReader(valid), int64(len(valid)), &all, meter{}); err != limit {
			t.Fatal("aggregate limit")
		}
	}
}

func TestManyEntries(t *testing.T) {
	var data bytes.Buffer
	w := zip.NewWriter(&data)
	for i := 0; i < 100001; i++ {
		if _, err := w.CreateHeader(&zip.FileHeader{Name: strconv.Itoa(i), Method: zip.Store}); err != nil {
			t.Fatal("fixture")
		}
	}
	if w.Close() != nil {
		t.Fatal("close")
	}
	// A later missing-metadata fallback would also be truncated. Require
	// the entry-count rejection before NewReader can allocate the index.
	if _, err := directory(bytes.NewReader(data.Bytes()), int64(data.Len()), &totals{bytes: maxRead}, meter{}); err != limit {
		t.Fatal("entry count preflight")
	}
	if r := run(t, data.String(), false); r.Status != "truncated" || r.Skipped == 0 {
		t.Fatal("entry count")
	}
}

func TestManifestHint(t *testing.T) {
	data := pack(t, mf, "Implementation-Title: Helper\r\nImplementation-Version: 1.2.3\r\nBuilt-By: qzmark\r\n")
	v := &fixture{dirs: map[string][]string{"/app": {"app.jar"}}, files: map[string]string{"/app/app.jar": data}}
	in := input(v, false)
	in.Application = "/app"
	got := read(in)
	bait(t, got)
	if got.Status != "partial" || len(got.Components) != 1 || got.Components[0].Purl != "" || got.Components[0].Name != "Helper" {
		t.Fatal("manifest is only a hint")
	}
}

// Simulate the cost of checking an entire 2,000-row mount table on each
// physical read. Assert the read count as well as recording elapsed time.
type mounted struct {
	fixtureFile
	table []string
	calls int
}

func (m *mounted) ReadAt(buf []byte, off int64) (int, error) {
	m.calls++
	for _, row := range m.table {
		if len(strings.Fields(row)) != 10 {
			return 0, contract.ErrUnreadable
		}
	}
	return m.Reader.ReadAt(buf, off)
}

func TestBufferedJar(t *testing.T) {
	pairs := []string{pomName, pomData}
	var m mounted
	for i := 0; i < 2000; i++ {
		id := strconv.Itoa(i)
		m.table = append(m.table, id+" 1 0:1 / /mnt/"+id+" rw - tmpfs tmpfs rw")
		if i != 0 {
			pairs = append(pairs, "lib/"+id+".class", "data")
		}
	}
	m.Reader = bytes.NewReader([]byte(pack(t, pairs...)))
	s := scan{in: input(nil, false), left: maxRead, result: contract.Result{Status: "read"}, refs: map[string]bool{}}
	src := &blocks{f: &m, budget: meter{}, left: &s.left, data: make([]byte, 0, blockSize)}
	start := time.Now()
	s.unpack(src, m.Size(), "/app/a.jar", nil, &totals{bytes: maxRead})
	elapsed := time.Since(start)
	t.Logf("2000 entries, 2000 simulated mounts: %v, %d reads", elapsed, m.calls)
	if len(s.result.Components) != 1 || m.calls > 16 || elapsed >= time.Second {
		t.Fatal("buffering")
	}
}
