package apk

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type testFile struct {
	*bytes.Reader
	file string
}

func (f testFile) Info() fsaccess.Info { return fsaccess.Info{Size: f.Size()} }
func (f testFile) Resolved() string    { return f.file }
func (f testFile) ReadAll(limit int64) ([]byte, error) {
	if f.Size() > limit {
		return nil, contract.ErrTooLarge
	}
	return io.ReadAll(f)
}

type fixture struct {
	contract.View
	files        map[string][]byte
	opened       []string
	denied, fail string
	stop, merged bool
}

func (v *fixture) Active() bool       { return !v.stop }
func (v *fixture) Reserve(int64) bool { return !v.stop }
func (v *fixture) Release(int64)      {}

func (v *fixture) Stat(p string) (fsaccess.Info, error) {
	if v.merged && (p == "/lib" || p == "/usr/lib") {
		return fsaccess.Info{Dev: 1, Ino: 2, IsDir: true}, nil
	}
	return fsaccess.Info{}, contract.ErrNotExist
}

func (v *fixture) ReadDir(dir string) ([]string, error) {
	var names []string
	for p := range v.files {
		if path.Dir(p) == dir {
			names = append(names, path.Base(p))
		}
	}
	return names, nil
}

func (v *fixture) WithFile(p string, limits contract.Limits, read func(contract.File) error) error {
	v.opened = append(v.opened, p)
	if p == v.denied {
		return contract.ErrDenied
	}
	b, ok := v.files[p]
	if !ok {
		return contract.ErrNotExist
	}
	err := read(testFile{bytes.NewReader(b), p})
	if p == v.fail {
		return contract.ErrUnreadable
	}
	return err
}

const (
	indexPath = cache + "/APKINDEX.BAIT.tar.gz"
	osPath    = "/etc/os-release"
	metadata  = "C:BAIT\nP:example\nV:2.1-r1\nA:x86_64\no:libexample\nT:BAIT\nU:https://BAIT.invalid\nm:BAIT\nL:BAIT\nD:BAIT\nc:BAIT\n"
	dbText    = metadata + "F:usr/bin\nM:BAIT\nR:agent\nZ:BAIT\na:BAIT\nF:opt/BAIT\nR:BAIT\n\n"
)

func newFixture(t *testing.T, hidden bool) (*fixture, contract.Input) {
	t.Helper()
	repo := url.URL{Scheme: "https", User: url.UserPassword("BAIT", "BAIT"), Host: "BAIT.invalid", Path: "/alpine/v3.25/main"}
	v := &fixture{files: map[string][]byte{
		database: []byte(dbText), osPath: []byte("ID=alpine\nVERSION_ID=3.25.1\nPRETTY_NAME=BAIT\n"),
		repositories: []byte(repo.String() + "\n"), cache + "/.netrc": []byte("BAIT"),
	}}
	policy, err := identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{NoNames: hidden})
	if err != nil {
		t.Fatal(err)
	}
	return v, contract.Input{Files: v, Budget: v, Names: policy, Slot: identity.Host}
}

func member(t *testing.T, files ...string) []byte {
	t.Helper()
	var raw bytes.Buffer
	z := gzip.NewWriter(&raw)
	z.Name = "BAIT"
	w := tar.NewWriter(z)
	for i := 0; i < len(files); i += 2 {
		header := &tar.Header{Name: files[i], Size: int64(len(files[i+1])), Mode: 0644, Uname: "BAIT"}
		if w.WriteHeader(header) != nil {
			t.Fatal("tar header")
		}
		if _, err := w.Write([]byte(files[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if w.Close() != nil || z.Close() != nil {
		t.Fatal("archive close")
	}
	return raw.Bytes()
}

func indexFixture(t *testing.T, text string) []byte {
	return append(member(t, ".SIGN.RSA.BAIT.rsa.pub", "BAIT"), member(t, "DESCRIPTION", "v3.25.1-9-g123abc\n", "APKINDEX", text)...)
}

func prop(c contract.Component, k string) string {
	for _, p := range c.Properties {
		if p.Name == "secmon:"+k {
			return p.Value
		}
	}
	return ""
}

func TestAPKIndexGolden(t *testing.T) {
	b, err := os.ReadFile("../../../testdata/apk/package.json")
	var want contract.Component
	if err != nil || json.Unmarshal(b, &want) != nil {
		t.Fatal("golden")
	}
	for _, hidden := range []bool{false, true} {
		v, in := newFixture(t, hidden)
		v.files[indexPath] = indexFixture(t, metadata+"\n")
		got := Slot().Read(in)
		if got.Status != "read" || !reflect.DeepEqual(got.Components, []contract.Component{want}) {
			t.Fatalf("unexpected component or status %s", got.Status)
		}
		data, err := json.Marshal(got)
		if err != nil || bytes.Contains(data, []byte("BAIT")) {
			t.Fatal("private field escaped")
		}
		paths, err := Slot().Owned(in, []string{"/usr/bin/agent", "/usr/bin/other"})
		if err != nil || !slices.Equal(paths, []string{"/usr/bin/agent"}) {
			t.Fatal("ownership")
		}
		for _, p := range v.opened {
			if p != database && p != osPath && p != indexPath && p != repositories {
				t.Fatal("unexpected open")
			}
		}
	}
}

func TestAPKOrigin(t *testing.T) {
	v, in := newFixture(t, false)
	repo := string(v.files[repositories])
	u, err := url.Parse(strings.TrimSuffix(repo, "\n"))
	if err != nil || u.User.Username() != "BAIT" {
		t.Fatal("missing repository user")
	}
	if password, ok := u.User.Password(); !ok || password != "BAIT" {
		t.Fatal("missing repository password")
	}
	check := func(status, evidence, pocket string) {
		t.Helper()
		got := read(in)
		if got.Status != status || len(got.Components) != 1 || prop(got.Components[0], "origin-evidence") != evidence || prop(got.Components[0], "origin-repository") != pocket {
			t.Fatalf("unexpected origin or status %s", got.Status)
		}
	}
	check("read", "", "")
	in.Slot = identity.SlotKey(strings.Repeat("a", 64))
	check("read", "image_package_db", "")
	v.files[indexPath] = indexFixture(t, strings.Replace(metadata, "2.1-r1", "2.2-r1", 1)+"\n")
	check("read", "", "")
	v.files[indexPath] = indexFixture(t, metadata+"\n")
	v.files[repositories] = []byte("https://BAIT.invalid/v3.25/community\n")
	check("read", "exact_version", "community")
	v.files[repositories] = append(v.files[repositories], repo...)
	check("read", "exact_version", "")
	v.fail = indexPath
	check("read", "", "")
	v.fail = ""
	v.denied = indexPath
	check("read", "", "")
	v.denied = ""
	for _, bad := range []string{"", "future-format\n", strings.TrimSuffix(repo, "\n"), strings.Repeat("x", 65537), "https://BAIT/v3.21/main\n"} {
		v.files[repositories] = []byte(bad)
		check("read", "", "")
	}
	delete(v.files, indexPath)
	delete(v.files, osPath)
	v.files[database] = []byte(strings.Replace(dbText, "o:libexample\n", "", 1))
	check("read", "", "")
	if strings.Contains(read(in).Components[0].Purl, "alpine") {
		t.Fatal("guessed distribution")
	}
}

func TestArchiveGaps(t *testing.T) {
	v, in := newFixture(t, false)
	ok := indexFixture(t, metadata+"\n")
	corrupt := bytes.Clone(ok)
	corrupt[len(corrupt)-5] ^= 1
	for _, bad := range [][]byte{
		{}, []byte("unknown format"), ok[:len(ok)-1], ok[:len(ok)/2], corrupt,
		indexFixture(t, ""), indexFixture(t, metadata), indexFixture(t, "X:future\n\n"),
		member(t, "DESCRIPTION", "v3.26.0", "APKINDEX", metadata+"\n"),
		member(t, "../APKINDEX", metadata+"\n"),
		append(bytes.Clone(ok), 1),
	} {
		v.files[indexPath] = bad
		got := read(in)
		db, _ := load(in, nil)
		_, _, gaps, _ := matchIndexes(in, db, "3.25")
		if got.Status != "read" || got.Skipped != 0 || gaps == 0 || len(got.Components) != 1 || prop(got.Components[0], "package-origin") != "unknown" {
			t.Fatalf("unreported archive gap for %d bytes: %s", len(bad), got.Status)
		}
	}
}

func TestArchiveBounds(t *testing.T) {
	v, in := newFixture(t, false)
	var signatures []string
	for i := 0; i < 9; i++ {
		signatures = append(signatures, ".SIGN.RSA.BAIT", strings.Repeat("a", 512))
	}
	for _, raw := range [][]byte{
		make([]byte, maxPacked+1),
		// Valid short rows isolate the expansion ratio from the line bound.
		indexFixture(t, strings.Repeat(metadata+"\n", 5000)),
		append(member(t, signatures...), member(t, "DESCRIPTION", "v3.25", "APKINDEX", metadata+"\n")...),
	} {
		v.files[indexPath] = raw
		got := read(in)
		db, _ := load(in, nil)
		_, _, gaps, limited := matchIndexes(in, db, "3.25")
		if got.Status != "read" || got.Skipped != 0 || gaps == 0 || !limited || len(got.Components) != 1 || prop(got.Components[0], "package-origin") != "unknown" {
			t.Fatalf("missed archive bound for %d bytes: %s", len(raw), got.Status)
		}
	}
}

func TestInstalledFailures(t *testing.T) {
	v, in := newFixture(t, false)
	delete(v.files, database)
	if read(in).Status != "absent" {
		t.Fatal("missing database")
	}
	for _, data := range []string{"", "XYZ:future\n", metadata, dbText + dbText, "P:broken\n\n", strings.Repeat("a", 65537), strings.Replace(dbText, "R:agent", "R:../private", 1)} {
		v.files[database] = []byte(data)
		got := read(in)
		if got.Status == "read" || got.Status == "absent" || len(got.Components) != 0 {
			t.Fatal("invalid database")
		}
	}
	v.files[database] = []byte(dbText)
	v.fail = database
	if got := read(in); got.Status != "unreadable" || len(got.Components) != 0 {
		t.Fatal("late failure")
	}
	if paths, err := owned(in, []string{"/usr/bin/agent"}); err == nil || len(paths) != 0 {
		t.Fatal("provisional ownership")
	}
	v.stop = true
	before := len(v.opened)
	if got := read(in); got.Status != "truncated" || got.Skipped == 0 || len(v.opened) != before {
		t.Fatal("budget")
	}
}

func TestMergedUsr(t *testing.T) {
	v, in := newFixture(t, true)
	v.merged = true
	delete(v.files, database)
	v.denied = database
	if read(in).Status != "absent" || slices.Contains(v.opened, database) {
		t.Fatal("absent APK was read through a directory alias")
	}
	v.files["/usr"+database] = []byte(dbText)
	if read(in).Status != "read" {
		t.Fatal("merged /usr")
	}
}

func TestInvalidAlpineRelease(t *testing.T) {
	v, in := newFixture(t, true)
	in.Slot = identity.SlotKey(strings.Repeat("a", 64))
	for _, bad := range []string{"", "321", "3a21", "2026011", "3.25a1", "3/25", "3.25/1", "3.23.0_alpha20250612", "3.25\nVERSION_ID=3.24"} {
		v.files[osPath] = []byte("ID=alpine\nVERSION_ID=" + bad + "\n")
		for _, cached := range []bool{false, true} {
			delete(v.files, indexPath)
			if cached {
				v.files[indexPath] = indexFixture(t, metadata+"\n")
			}
			got := read(in)
			if len(got.Components) != 1 {
				t.Fatal("lost installed package")
			}
			c := got.Components[0]
			if !strings.HasPrefix(c.Purl, "pkg:apk/alpine/") || strings.Contains(c.Purl, "distro=") ||
				prop(c, "origin-evidence") != "" || prop(c, "package-origin") != "unknown" {
				t.Fatalf("invalid release accepted: %s", bad)
			}
		}
	}
}
