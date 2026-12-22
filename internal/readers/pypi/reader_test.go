package pypi

import (
	"bytes"
	"encoding/json"
	"net/url"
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
	linkCount           string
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
		return fsaccess.ErrHardlink
	}
	if p == v.linkCount {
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

const poetry = "[[package]]\nname = \"Demo__Pkg.BAIT\"\nversion = '1.0rc1+Local.2'\nfiles = [\n {file = \"BAIT.whl\", hash = \"BAIT\"},\n]\n[package.source]\nurl = 'https://BAIT.invalid/'\n[metadata]\nlock-version = \"2.1\""
const uv = "version = 1\nrevision = 3\n[[package]]\nname = 'Demo__Pkg.BAIT'\nversion = '1.0rc1+Local.2'\nsource = {registry = 'https://BAIT.invalid'}\n"
const metadata = "Metadata-Version: 2.4\r\nName: Demo__Pkg.BAIT\r\nVersion: 1.0rc1+Local.2\r\nAuthor-email: BAIT@invalid\r\n\r\nName: ignored\r\n"
const pipfile = `{"_meta":{"pipfile-spec":6,"sources":[{"url":"https://BAIT.invalid"}]},"default":{"Demo__Pkg.BAIT":{"version":"==1.0rc1+Local.2","hashes":["BAIT"]}},"develop":{}}`
const pin = "Demo__Pkg.BAIT==1.0rc1+Local.2"

func TestPythonFormats(t *testing.T) {
	for name, data := range map[string]string{"poetry.lock": poetry, "uv.lock": uv, "Pipfile.lock": pipfile, "requirements-dev.txt": pin, "METADATA": metadata} {
		b := Parse(sample("", data), meter{}, name)
		if b.Status != "read" || len(b.Entries) != 1 || b.Entries[0] != (Package{"demo-pkg-bait", "1.0rc1+Local.2", name == "poetry.lock"}) {
			t.Errorf("coordinate %s status %s", name, b.Status)
		}
		short := data[:len(data)/3]
		if name == "poetry.lock" {
			// A complete first block is valid. Cut inside its version literal.
			short = data[:strings.Index(data, "Local")]
		}
		for _, invalid := range []string{"", short} {
			if Parse(sample("", invalid), meter{}, name).Status == "read" {
				t.Errorf("short %s", name)
			}
		}
		f := sample("", data)
		f.size = maxFile + 1
		if Parse(f, meter{}, name).Status != "truncated" {
			t.Errorf("oversized %s", name)
		}
	}
}

func TestRequirementsGaps(t *testing.T) {
	index := url.URL{Scheme: "https", User: url.UserPassword("BAIT", "BAIT"), Host: "invalid", Path: "/"}
	git := url.URL{Scheme: "git+https", User: url.User("BAIT"), Host: "invalid"}
	for _, tc := range []struct {
		source       string
		withPassword bool
	}{{index.String(), true}, {git.String(), false}} {
		u, err := url.Parse(tc.source)
		if err != nil || u.User.Username() != "BAIT" {
			t.Fatal("missing requirement user")
		}
		if password, ok := u.User.Password(); ok != tc.withPassword || (ok && password != "BAIT") {
			t.Fatal("unexpected requirement password form")
		}
	}
	for _, line := range []string{
		"# BAIT", "-r BAIT.txt", "--index-url " + index.String(), git.String(), "pkg @ " + index.String(),
		"pkg~=3", "pkg==2.*", "pkg===2", "pkg>=1", "pkg==1 ; x",
	} {
		v := &view{dirs: map[string][]string{"/app": {"requirements-dev.txt"}}, files: map[string]string{"/app/requirements-dev.txt": pin + "\n" + line}}
		r := read(input(t, v, false))
		clean(t, r)
		if r.Status != "partial" || r.Skipped != 1 || len(r.Components) != 1 {
			t.Error("inexact requirement")
		}
	}
}

func TestTOMLLimits(t *testing.T) {
	for _, tc := range []struct{ data, status string }{
		{uv + "x = " + strings.Repeat("[", 33) + strings.Repeat("]", 33), "truncated"},
		{strings.Repeat("[[package]]\nname='a'\nversion='1'\n", maxEntries+1), "truncated"},
		{uv + "x = [", "partial"}, {uv + "unrecognized", "partial"},
		{"[[package]]\nname = \"\"\"BAIT\"\"\"\nversion = '1'", "partial"},
		{"[[package]]\nname='a'\nversion='1'\nversion='2'", "partial"},
		{"version = 99\n" + uv, "unsupported"},
	} {
		if got := Parse(sample("", tc.data), meter{}, "uv.lock"); got.Status != tc.status || got.Skipped == 0 {
			t.Errorf("expected %s, got %s", tc.status, got.Status)
		}
	}
	for name, data := range map[string]string{"poetry.lock": strings.Replace(poetry, "2.1", "99", 1), "Pipfile.lock": strings.Replace(pipfile, "6", "99", 1), "METADATA": strings.Replace(metadata, "2.4", "99", 1)} {
		if Parse(sample("", data), meter{}, name).Status != "unsupported" {
			t.Errorf("unknown version %s", name)
		}
	}
}

func TestLocalVersionAndDirectSources(t *testing.T) {
	for _, tc := range []struct{ file, data, purl string }{
		{"requirements.txt", "Example_Pkg==2.0+cu118", "pkg:pypi/example-pkg@2.0%2Bcu118"},
		{"uv.lock", strings.Replace(uv, "registry", "git", 1), "pkg:pypi/demo-pkg-bait"},
		{"poetry.lock", poetry, "pkg:pypi/demo-pkg-bait"},
		{"Pipfile.lock", strings.Replace(pipfile, "\"hashes\"", "\"path\":\"/BAIT\",\"hashes\"", 1), "pkg:pypi/demo-pkg-bait"},
	} {
		v := &view{dirs: map[string][]string{"/app": {tc.file}}, files: map[string]string{"/app/" + tc.file: tc.data}}
		out := read(input(t, v, false))
		clean(t, out)
		if out.Status != "read" || len(out.Components) != 1 || out.Components[0].Purl != tc.purl {
			t.Error("wrong version projection", tc.file, out.Status)
		} else if c := out.Components[0]; tc.file != "requirements.txt" && (c.Version != "" || len(c.Properties) != 2 ||
			c.Properties[1].Name != "secmon:unresolved-version" || c.Properties[1].Value != "1.0rc1+Local.2") {
			t.Error("direct source was classified as a release")
		}
	}
}

func TestPrivatePythonVersions(t *testing.T) {
	for _, tc := range []struct {
		version string
		allowed bool
	}{
		{"1!2.3", false}, {"2.0.dev1+privatebait.3", false}, {"2.0+local", false},
		{"2.0.dev", false}, {"2.0.dev3", true}, {"2.0rc1", true}, {"2.0", true},
	} {
		for _, file := range []string{"requirements.txt", "poetry.lock"} {
			data := "requests==" + tc.version
			if file == "poetry.lock" {
				data = strings.NewReplacer("Demo__Pkg.BAIT", "requests", "1.0rc1+Local.2", tc.version).Replace(poetry)
			}
			var ref string
			for _, hidden := range []bool{false, true} {
				v := &view{dirs: map[string][]string{"/app": {file}}, files: map[string]string{"/app/" + file: data}}
				r := read(input(t, v, hidden))
				clean(t, r)
				if r.Status != "read" || len(r.Components) != 1 {
					t.Fatalf("%s %s: lost installation", file, tc.version)
				}
				c := r.Components[0]
				want, purl := tc.version, "pkg:pypi/requests"
				if hidden && !tc.allowed {
					want = ""
				}
				if file == "poetry.lock" && want != "" {
					if len(c.Properties) != 2 || c.Properties[1] != (contract.Property{Name: "secmon:unresolved-version", Value: want}) {
						t.Errorf("%s: wrong unresolved version", tc.version)
					}
					want = ""
				} else if len(c.Properties) != 1 {
					t.Errorf("%s: unexpected property", tc.version)
				}
				if want != "" {
					purl += "@" + strings.ReplaceAll(want, "+", "%2B")
				}
				if c.Name != "requests" || c.Version != want || c.Purl != purl || c.BOMRef == "" || strings.Contains(c.BOMRef, "privatebait") || hidden && c.BOMRef != ref {
					t.Errorf("%s %s hidden=%t: wrong coordinate or key", file, tc.version, hidden)
				}
				ref = c.BOMRef
			}
		}
	}
}

func TestVirtualEnvironments(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		v := &view{dirs: map[string][]string{"/app": {".env", "BAIT", "requirements.txt", "pip.conf"}}, files: map[string]string{"/app/requirements.txt": pin, "/app/poetry.lock": poetry, "/app/uv.lock": uv, "/app/Pipfile.lock": pipfile}}
		for _, env := range []string{".venv", "venv"} {
			lib := "/app/" + env + "/lib"
			site := lib + "/python3.12/site-packages"
			v.dirs[lib] = []string{"python3.12", "other"}
			v.dirs[site] = []string{"demo.dist-info", "BAIT", "demo.egg-info"}
			v.files[site+"/demo.dist-info/METADATA"] = metadata
		}
		r := Slot().Read(input(t, v, hidden))
		clean(t, r)
		if r.Status != "read" || len(r.Components) != 2 || len(v.opened) != 6 {
			t.Fatalf("environment coverage %s %d", r.Status, len(r.Components))
		}
		for _, c := range r.Components {
			if hidden && (c.Name != "private" || c.Version != "" || c.Purl != "" || len(c.Properties) != 1) {
				t.Error("private pypi package")
			} else if !hidden && (c.Name != "demo-pkg-bait" || !strings.HasPrefix(c.Purl, "pkg:pypi/demo-pkg-bait")) {
				t.Error("missing application package")
			}
		}
		v.broken = "/app/requirements.txt"
		r = read(input(t, v, hidden))
		if r.Status != "unreadable" || len(r.Components) != 0 {
			t.Error("close")
		}
	}
}

func TestListedLimits(t *testing.T) {
	v := &view{dirs: map[string][]string{"/app": {"requirements-a.txt", "requirements-b.txt"}}, files: map[string]string{
		"/app/requirements-a.txt": strings.Repeat("x", maxFile+1),
		"/app/requirements-b.txt": pin,
	}}
	r := read(input(t, v, false))
	if r.Status != "truncated" || r.Skipped != 1 || len(r.Components) != 1 {
		t.Error("one oversized listed file hid the next")
	}
}
