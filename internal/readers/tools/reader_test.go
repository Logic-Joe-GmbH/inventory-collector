package tools

import (
	"bytes"
	"encoding/binary"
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
		return fsaccess.ErrHardlink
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

const global = "/usr/local/lib/node_modules"
const first = "/home/BAIT-a"
const second = "/home/BAIT-b"
const lock = `{"lockfileVersion":3,"packages":{
"node_modules/@sample/alpha":{"version":"1.0.0","resolved":"https://registry.npmjs.org/@sample/alpha/-/alpha-1.0.0.tgz"},
"node_modules/bravo":{"version":"2.0.0","resolved":"https://registry.npmjs.org/bravo/-/bravo-2.0.0.tgz"},
"node_modules/charlie":{"version":"3.0.0","resolved":"https://registry.npmjs.org/charlie/-/charlie-3.0.0.tgz"}
}}`
const bravo = `{"name":"bravo","version":"2.0.0","_resolved":"https://BAIT.invalid","author":"BAIT","bin":"BAIT"}`

func cliFixture() *view {
	return &view{dirs: map[string][]string{global: {"@sample", "bravo", "charlie", ".package-lock.json", ".bin", ".npmrc"}, global + "/@sample": {"alpha"}},
		files: map[string]string{
			global + "/.package-lock.json":         lock,
			global + "/@sample/alpha/package.json": `{"name":"@sample/alpha","version":"1.0.0","description":"BAIT"}`,
			global + "/bravo/package.json":         bravo,
			global + "/charlie/package.json":       `{"name":"charlie","version":"3.0.0","repository":"BAIT"}`,
		}}
}

func TestThreeGlobalCLIs(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		v := cliFixture()
		if !hidden {
			// npm 11 global installs have no hidden lock.
			delete(v.files, global+"/.package-lock.json")
		}
		in := input(t, v, hidden)
		for _, slot := range []identity.SlotKey{identity.Host, identity.SlotKey(strings.Repeat("a", 64))} {
			in.Slot = slot
			r := Slot().Read(in)
			clean(t, r)
			if r.Status != "read" || len(r.Components) != 3 {
				t.Fatalf("cli count %d status %s", len(r.Components), r.Status)
			}
			want := map[string]string{"@sample/alpha": "1.0.0", "bravo": "2.0.0", "charlie": "3.0.0"}
			for _, c := range r.Components {
				if hidden {
					if c.Name != "private" || c.Purl != "" || c.Version == "" {
						t.Error("evidence overrode name protection")
					}
					continue
				}
				if want[c.Name] != c.Version || c.Purl != "pkg:npm/"+strings.ReplaceAll(c.Name, "@", "%40")+"@"+c.Version || c.Properties[1].Value != "system" {
					t.Error("public coordinate")
				}
				delete(want, c.Name)
			}
			if !hidden && len(want) != 0 {
				t.Error("missing CLI")
			}
		}
	}
}

func TestRegistryEvidence(t *testing.T) {
	const dir = first + "/.npm-global/lib/node_modules"
	const record = `"node_modules/bravo":{"version":"2.0.0","resolved":"https://registry.npmjs.org/bravo/-/bravo-2.0.0.tgz"}`
	for _, change := range []string{
		`"node_modules/bravo":{"version":"2.0.0"}`,
		strings.Replace(record, "https:", "http:", 1),
		strings.Replace(record, "npmjs.org", "npmjs.org.BAIT", 1),
		strings.Replace(record, "2.0.0", "2.1.0", 1),
		strings.Replace(record, "bravo-2", "BAIT-2", 1),
		strings.Replace(record, "//", "//BAIT:BAIT@", 1),
		strings.Replace(record, "node_modules/", "node_modules/other/node_modules/", 1),
		record + "," + strings.Replace(record, "npmjs.org", "npmjs.org.BAIT", 1),
		strings.Replace(record, `"version":`, `"name":"BAIT","version":`, 1),
	} {
		v := &view{dirs: map[string][]string{dir: {"bravo"}}, files: map[string]string{
			dir + "/bravo/package.json": bravo, dir + "/.package-lock.json": strings.Replace(lock, record, change, 1),
		}}
		in := input(t, v, false)
		in.Homes = []string{first}
		r := read(in)
		clean(t, r)
		data, _ := json.Marshal(r)
		if len(r.Components) != 1 || bytes.Contains(data, []byte("bravo")) || r.Components[0].Version != "2.0.0" {
			t.Error("unproven name")
		}
	}
}

func TestPrivateManifest(t *testing.T) {
	const dir = first + "/.npm-global/lib/node_modules"
	v := &view{dirs: map[string][]string{dir: {"private-bait"}}, files: map[string]string{
		dir + "/private-bait/package.json": `{"name":"private-bait","version":"2.0.0","_resolved":"https://registry.npmjs.org/private-bait/-/private-bait-2.0.0.tgz"}`}}
	in := input(t, v, false)
	in.Homes = []string{first}
	r := read(in)
	if len(r.Components) != 1 || len(r.Components[0].Name) != 64 || r.Components[0].Purl != "" || r.Components[0].Version != "2.0.0" {
		t.Error("manifest alone disclosed a coordinate")
	}
}

func TestListedPersonalTool(t *testing.T) {
	const dir = first + "/.nvm/versions/node/v22/lib/node_modules"
	v := &view{dirs: map[string][]string{first + "/.nvm/versions/node": {"v22"}, dir: {"lodash"}}, files: map[string]string{
		dir + "/lodash/package.json": `{"name":"lodash","version":"4.17.21"}`}}
	for _, hidden := range []bool{false, true} {
		in := input(t, v, hidden)
		in.Homes = []string{first}
		r := read(in)
		if len(r.Components) != 1 || r.Components[0].Purl != "pkg:npm/lodash@4.17.21" || r.Components[0].Properties[1].Value != "person" {
			t.Error("listed public tool missing")
		}
	}
}

func TestGlobalPlaces(t *testing.T) {
	v := &view{dirs: map[string][]string{}, files: map[string]string{}}
	for _, dir := range []string{"/usr/lib/node_modules", first + "/.npm-global/lib/node_modules", second + "/.npm-global/lib/node_modules", first + "/.nvm/versions/node/v20/lib/node_modules", first + "/.nvm/versions/node/v22/lib/node_modules"} {
		v.dirs[dir] = []string{"bravo"}
		v.files[dir+"/bravo/package.json"] = bravo
		v.files[dir+"/.package-lock.json"] = lock
	}
	v.dirs[first+"/.nvm/versions/node"] = []string{"v20", "v22"}
	v.dirs[first+"/.local/share/pnpm/global"] = []string{"5"}
	v.files[first+"/.local/share/pnpm/global/5/pnpm-lock.yaml"] = "lockfileVersion: '9.0'\npackages:\n  'BAIT@1.2.3':\n    resolution: {tarball: 'https://BAIT.invalid'}\n"
	v.files[first+"/.config/yarn/global/yarn.lock"] = "# yarn lockfile v1\nBAIT@1:\n  version \"1.0.0\"\n  resolved \"https://BAIT.invalid\"\n"
	v.files[first+"/.bun/install/global/bun.lock"] = `{"lockfileVersion":1,"packages":{"BAIT":["BAIT@1.0.0","https://BAIT.invalid",{},],},}`
	v.files[first+"/.config/composer/vendor/composer/installed.json"] = `[{"name":"vendor/BAIT","version":"1.2.3","source":{"url":"https://BAIT.invalid"}}]`
	for _, root := range []string{"/opt/pipx/venvs", first + "/.local/share/pipx/venvs"} {
		v.dirs[root] = []string{"BAIT"}
		lib := root + "/BAIT/lib"
		v.dirs[lib] = []string{"python3.12"}
		site := lib + "/python3.12/site-packages"
		v.dirs[site] = []string{"BAIT.dist-info", "other"}
		v.files[site+"/BAIT.dist-info/METADATA"] = "Name: BAIT\nVersion: 1.0.0\nAuthor-email: BAIT@invalid\n"
	}
	for _, hide := range []bool{false, true} {
		in := input(t, v, hide)
		in.Homes = []string{first, second}
		r := read(in)
		clean(t, r)
		if r.Status != "read" || len(r.Components) != 11 {
			t.Fatalf("place count %d status %s", len(r.Components), r.Status)
		}
		ids := map[string]bool{}
		public, system := 0, 0
		for _, c := range r.Components {
			ids[c.Properties[0].Value] = true
			if c.Properties[1].Value == "system" {
				system++
			}
			if c.Name == "bravo" {
				public++
			} else if !hide && c.Properties[1].Value == "system" {
				if c.Purl != "pkg:pypi/bait@1.0.0" {
					t.Error("missing system pipx coordinate")
				}
			} else if c.Purl != "" || c.Version == "" || hide && c.Name != "private" || !hide && len(c.Name) != 64 {
				t.Error("unproven package")
			}
		}
		if len(ids) != 11 || hide && public != 0 || !hide && public != 5 || system != 2 {
			t.Error("distinct homes, prefixes or public evidence lost")
		}
		goListed := false
		for _, dir := range v.listed {
			if dir == first || dir == second || dir == "/home" {
				t.Error("listed a home")
			}
			if dir == first+"/go/bin" {
				goListed = true
			}
		}
		if !goListed {
			t.Error("missing Go directory")
		}
	}
}

func TestFailedEvidenceAndLinks(t *testing.T) {
	v := cliFixture()
	v.hard = global + "/bravo/package.json"
	r := read(input(t, v, false))
	if len(r.Components) != 2 || r.Status != "partial" || r.Skipped != 1 {
		t.Error("hard link to outside accepted")
	}
	v.hard = ""
	v.alias = global + "/.package-lock.json"
	r = read(input(t, v, false))
	if len(r.Components) != 0 || r.Status != "unreadable" {
		t.Error("evidence from another installation")
	}
	v.alias = ""
	v.broken = global + "/charlie/package.json"
	r = read(input(t, v, false))
	if len(r.Components) != 0 || r.Status != "unreadable" {
		t.Error("failed close")
	}
	v = &view{dirs: map[string][]string{global: {}}}
	if read(input(t, v, false)).Status != "read" || read(input(t, &view{}, false)).Status != "absent" {
		t.Error("empty and absent")
	}
}

func TestGoTool(t *testing.T) {
	dir := first + "/go/bin"
	v := &view{dirs: map[string][]string{dir: {"BAIT"}}, files: map[string]string{dir + "/BAIT": "\x7fELF"}}
	in := input(t, v, false)
	in.Homes = []string{first}
	r := read(in)
	clean(t, r)
	if r.Status != "partial" || r.Skipped == 0 {
		t.Error("malformed program")
	}
	v.files[dir+"/BAIT"] = goFixture()
	r = read(in)
	if r.Status != "read" || len(r.Owners) != 1 || r.Owners[0].Device != 1 || r.Owners[0].Inode != 2 || len(r.Unproven) != 1 {
		t.Fatalf("program status %s, owners %d, pending %d", r.Status, len(r.Owners), len(r.Unproven))
	}
	c := r.Unproven[0].Component
	if len(c.Components) != 2 || c.Components[0].Purl != "pkg:golang/stdlib@1.27.5" || c.Components[1].Name != "private" {
		t.Error("Go dependencies")
	}
	clean(t, contract.Result{Components: []contract.Component{c}})
	data, err := json.Marshal(r)
	if err != nil || bytes.Contains(data, []byte("Owners")) || bytes.Contains(data, []byte("BAIT")) {
		t.Error("local evidence serialized")
	}
	v.broken = dir + "/BAIT"
	r = read(in)
	if r.Status != "unreadable" || len(r.Owners)+len(r.Unproven) != 0 {
		t.Error("retained provisional ownership")
	}
}

// Synthetic ELF64 layout as in our gobin package. No executable payload.
func goFixture() string {
	h := make([]byte, 512)
	copy(h, "\x7fELF\x02\x01\x01")
	order := binary.LittleEndian
	for off, value := range map[int]uint16{16: 2, 18: 62, 20: 1, 32: 64, 40: 128, 52: 64, 54: 56, 56: 1, 58: 64, 60: 3, 62: 1, 64: 1, 68: 6, 72: 512, 80: 4096} {
		order.PutUint16(h[off:], value)
	}
	names := "\x00.shstrtab\x00.go.buildinfo\x00"
	copy(h[320:], names)
	for off, value := range map[int]uint16{192: 1, 196: 3, 216: 320, 224: uint16(len(names)), 256: 11, 260: 1, 264: 3, 272: 4096, 280: 512} {
		order.PutUint16(h[off:], value)
	}
	info := make([]byte, 32)
	copy(info, "\xff Go buildinf:\x08\x02")
	module := strings.Repeat("x", 16) + "path\tBAIT\nmod\tBAIT.invalid/main\t(devel)\t\nbuild\t-ldflags=BAIT\n" + strings.Repeat("x", 16)
	for _, field := range []string{"go1.27.5", module} {
		info = binary.AppendUvarint(info, uint64(len(field)))
		info = append(info, field...)
	}
	info = append(info, make([]byte, 1024)...)
	order.PutUint64(h[288:], uint64(len(info)))
	order.PutUint64(h[96:], uint64(len(info)))
	order.PutUint64(h[104:], uint64(len(info)))
	return string(append(h, info...))
}
