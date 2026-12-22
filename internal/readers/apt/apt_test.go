package apt

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type memoryFile struct {
	*strings.Reader
	name string
}

func (f memoryFile) Info() fsaccess.Info { return fsaccess.Info{Size: f.Size()} }
func (f memoryFile) Resolved() string    { return f.name }

type view struct {
	contract.View
	files        map[string]string
	opened       []string
	denied, fail string
}

func (v *view) Stat(p string) (fsaccess.Info, error) {
	if value, ok := v.files[p]; ok {
		return fsaccess.Info{Size: int64(len(value))}, nil
	}
	return fsaccess.Info{}, contract.ErrNotExist
}

func (v *view) ReadDir(p string) ([]string, error) {
	var names []string
	for file := range v.files {
		if path.Dir(file) == p && !fsaccess.DeniedName(path.Base(file), true) {
			names = append(names, path.Base(file))
		}
	}
	if len(names) == 0 {
		return nil, contract.ErrNotExist
	}
	return names, nil
}

func (v *view) WithFile(p string, limits contract.Limits, read func(contract.File) error) error {
	v.opened = append(v.opened, p)
	if p == v.denied {
		return contract.ErrDenied
	}
	value, ok := v.files[p]
	if !ok {
		return contract.ErrNotExist
	}
	err := read(memoryFile{strings.NewReader(value), p})
	if p == v.fail {
		return contract.ErrUnreadable
	}
	return err
}

type meter struct{ stopped bool }

func (m meter) Active() bool       { return !m.stopped }
func (m meter) Reserve(int64) bool { return !m.stopped }
func (m meter) Release(int64)      {}

func input(t *testing.T, files map[string]string, hidden bool) contract.Input {
	t.Helper()
	policy, err := identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{NoNames: hidden})
	if err != nil {
		t.Fatal(err)
	}
	return contract.Input{Files: &view{files: files}, Slot: identity.Host, Budget: meter{}, Names: policy, Now: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)}
}

func properties(c contract.Component) map[string]string {
	m := map[string]string{}
	for _, p := range c.Properties {
		m[p.Name] = p.Value
	}
	return m
}

func load(t *testing.T, name string, value any) {
	t.Helper()
	b, err := os.ReadFile("../../../testdata/" + name)
	if err != nil || json.Unmarshal(b, value) != nil {
		t.Fatalf("invalid fixture %s", name)
	}
}

const (
	systemFile = "/etc/os-release"
	systemData = "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\nID_LIKE=debian\nNAME=BAIT\nHOME_URL=https://BAIT.invalid/\n"
	entry      = "Package: example-agent\nArchitecture: amd64\nVersion: 1.0-1\n"
	installed  = entry + "Status: install ok installed\nMaintainer: BAIT\nDescription: BAIT\n BAIT\n"
)

func TestSharedVectors(t *testing.T) {
	var headers map[string]string
	var data struct {
		Pockets map[string]string `json:"expect_pockets"`
		Cases   []struct {
			Name, Distribution, Codename string
			Now                          time.Time
			Installed                    struct{ Name, Architecture, Version, Status string }
			Indexes                      map[string][]string
			Expect                       struct {
				Packages struct {
					Status, Candidates string
					Reasons            []string `json:"candidate_reasons"`
				}
				Properties map[string]string
			}
		}
	}
	load(t, "apt/headers.json", &headers)
	load(t, "apt/cases.json", &data)
	if len(data.Cases) < 21 || len(data.Pockets) != len(headers) {
		t.Fatal("incomplete vectors")
	}
	for _, tc := range data.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			p := tc.Installed
			files := map[string]string{
				systemFile: "ID=" + tc.Distribution + "\nVERSION_CODENAME=" + tc.Codename + "\nVERSION_ID=12\n",
				statusFile: "Package: " + p.Name + "\nVersion: " + p.Version + "\nArchitecture: " + p.Architecture + "\nStatus: " + p.Status + "\n",
			}
			in := input(t, files, false)
			in.Now = tc.Now
			for name, versions := range tc.Indexes {
				prefix := "BAIT_" + name
				files[lists+"/"+prefix+"_InRelease"] = headers[name]
				os, _ := system(in)
				header, _, _ := readHeader(in, prefix+"_InRelease", os)
				if header == nil || header.source.Pocket != data.Pockets[name] {
					t.Fatalf("pocket %s", name)
				}
				if versions != nil {
					content := "Package: unrelated\nVersion: 1\nArchitecture: amd64\n\n"
					for _, version := range versions {
						content += "Package: " + p.Name + "\nArchitecture: " + p.Architecture + "\nVersion: " + version + "\n\n"
					}
					files[lists+"/"+prefix+"_main_binary-"+p.Architecture+"_Packages"] = content
				}
			}
			got := Slot().Read(in)
			want := tc.Expect.Packages
			if got.Status != want.Status || got.Candidates != want.Candidates || !slices.Equal(got.CandidateReasons, want.Reasons) || len(got.Components) != 1 {
				t.Fatalf("status %s, candidates %s, reasons %v", got.Status, got.Candidates, got.CandidateReasons)
			}
			props := properties(got.Components[0])
			maps.DeleteFunc(props, func(k, _ string) bool {
				return !strings.HasPrefix(k, "secmon:candidate-") && k != "secmon:package-held"
			})
			if !maps.Equal(props, tc.Expect.Properties) {
				t.Fatalf("candidate properties %v", props)
			}
		})
	}
}

func TestDebianSecurityComponents(t *testing.T) {
	var headers map[string]string
	load(t, "apt/headers.json", &headers)
	files := map[string]string{
		statusFile: installed, systemFile: "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
	}
	for _, suite := range []string{"bookworm", "bookworm-updates", "bookworm-security"} {
		prefix := lists + "/archive_dists_" + suite
		component, content := "main", strings.Replace(entry, "example-agent", "unrelated", 1)
		if suite == "bookworm-security" {
			component, content = "updates/main updates/contrib updates/non-free-firmware updates/non-free", entry
		}
		files[prefix+"_InRelease"] = headers[suite] + "Components: " + component + "\n"
		files[prefix+"_main_binary-amd64_Packages"] = content
	}
	in := input(t, files, false)
	got := read(in)
	if got.Candidates != "read" || len(got.Components) != 1 || properties(got.Components[0])["secmon:origin-evidence"] != "exact_version" {
		t.Fatal("missing Debian security index")
	}
	for _, suite := range []string{"bookworm", "bookworm-updates", "bookworm-security"} {
		key := lists + "/archive_dists_" + suite + "_InRelease"
		header := files[key]
		component := "updates/main"
		if suite == "bookworm-security" {
			component = "updates/contrib"
		}
		files[key] = headers[suite] + "Components: " + component + "\n"
		if got := read(in); got.Candidates != "unavailable" {
			t.Fatal("accepted wrong pocket or component")
		}
		files[key] = header
	}
}

func TestDebianSourceSuites(t *testing.T) {
	var headers map[string]string
	load(t, "apt/headers.json", &headers)
	for _, tc := range []struct {
		name, code, suite, security, directory string
	}{
		{"alias paths", "bookworm", "oldstable", "oldstable", "oldstable"},
		{"codename paths", "bookworm", "oldstable", "oldstable", "bookworm"},
		{"transition", "bookworm", "oldstable", "stable", "bookworm"},
		{"fixed", "bookworm", "bookworm", "bookworm", "bookworm"},
		// A mismatched VERSION_ID must remain visible in the PURL. Never infer
		// bookworm from 12 or relabel a trixie source to agree with the package.
		{"version mismatch", "trixie", "stable", "stable", "stable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{
				statusFile: installed, systemFile: "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=" + tc.code + "\n",
			}
			for _, suffix := range []string{"", "-security", "-updates"} {
				stem, content := tc.suite, entry
				if suffix == "-security" {
					stem, content = tc.security, strings.Replace(entry, "1.0-1", "1.0-3", 1)
				}
				prefix := lists + "/archive_dists_" + tc.directory + suffix
				header := strings.Replace(headers["bookworm"+suffix], "bookworm", tc.code, 1)
				files[prefix+"_InRelease"] = strings.Replace(header, "oldstable", stem, 1)
				files[prefix+"_main_binary-amd64_Packages"] = content
			}
			got := Slot().Read(input(t, files, false))
			if got.Status != "read" || got.Candidates != "read" || len(got.Components) != 1 || len(got.Sources) != 3 {
				t.Fatal("incomplete Debian indexes")
			}
			c := got.Components[0]
			p := properties(c)
			if c.Purl != "pkg:deb/debian/example-agent@1.0-1?distro=debian-12&upstream=example-agent" || c.BOMRef != c.Purl ||
				p["secmon:origin-evidence"] != "exact_version" || p["secmon:candidate-result"] != "newer" ||
				p["secmon:candidate-version"] != "1.0-3" || p["secmon:candidate-pocket"] != "security" {
				t.Fatal("package identity or offer changed")
			}
			want := map[string]string{"release": tc.code, "security": tc.code + "-security", "updates": tc.code + "-updates"}
			for _, s := range got.Sources {
				if s.Origin != "Debian" || s.Suite != want[s.Pocket] {
					t.Errorf("unexpected suite %q for %s", s.Suite, s.Pocket)
				}
				delete(want, s.Pocket)
			}
		})
	}
}

func TestAptSuiteBoundaries(t *testing.T) {
	var headers map[string]string
	load(t, "apt/headers.json", &headers)
	security := headers["bookworm-security"]
	for _, tc := range []struct{ name, base, header, index, candidates, suite string }{
		{"current", "bookworm", security, entry, "read", "bookworm-security"},
		{"wrong label", "bookworm", strings.Replace(security, "Debian-Security", "Debian", 1), entry, "unavailable", "other"},
		{"wrong release", "bookworm", strings.Replace(security, "bookworm", "trixie", 1), entry, "unavailable", "other"},
		{"wrong suffix", "bookworm", strings.Replace(security, "oldstable-security", "oldstable-updates", 1), entry, "unavailable", "other"},
		{"foreign", "bookworm", headers["vendor"], entry, "unavailable", "other"},
		{"expired", "bookworm", headers["security-short-validity"], entry, "stale", "oldstable-security"},
		{"invalid expiry", "bookworm", headers["security-bad-expiry"], entry, "unavailable", "oldstable-security"},
		{"duplicate", "bookworm", security + "Codename: bookworm-security\n", entry, "unavailable", ""},
		{"empty index", "bookworm", security, "", "unavailable", "oldstable-security"},
		{"ubuntu", "noble", headers["noble-security"], entry, "read", "noble-security"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{statusFile: installed, systemFile: "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n"}
			if tc.base == "noble" {
				files[systemFile] = systemData
			}
			prefix := lists + "/archive_dists_" + tc.base
			for _, suffix := range []string{"", "-updates"} {
				files[prefix+suffix+"_InRelease"] = headers[tc.base+suffix]
				files[prefix+suffix+"_main_binary-amd64_Packages"] = entry
			}
			files[prefix+"-security_InRelease"] = tc.header
			files[prefix+"-security_main_binary-amd64_Packages"] = tc.index
			got := Slot().Read(input(t, files, false))
			if got.Status != "read" || got.Candidates != tc.candidates || len(got.Components) != 1 {
				t.Fatal("unexpected candidate coverage")
			}
			want := "unknown"
			if tc.candidates == "read" {
				want = "none_newer"
			}
			if properties(got.Components[0])["secmon:candidate-result"] != want {
				t.Fatal("unexpected offer")
			}
			var suite string
			for _, s := range got.Sources {
				if s.Pocket == "security" || s.Pocket == "other" {
					suite = s.Suite
				}
			}
			if suite != tc.suite {
				t.Fatalf("unexpected suite %q", suite)
			}
		})
	}
}

func TestJournalFragmentsOwnership(t *testing.T) {
	files := map[string]string{
		statusFile: installed, systemFile: systemData,
		fragments + "/libexample":         strings.Replace(entry, "example-agent", "libexample", 1),
		fragments + "/libexample.md5sums": strings.Repeat("a", 32) + "  usr/lib/libexample.so\n",
		journal + "/0001":                 strings.Replace(installed, "1.0-1", "2.0-2", 1),
		journal + "/0002":                 strings.Replace(strings.Replace(installed, "1.0-1", "2.0-3", 1), "install ok installed", "hold ok unpacked", 1),
		journal + "/tmp.i":                "BAIT",
		infoDir + "/example-agent.list":   "/.\n/usr/bin/example\n",
		infoDir + "/uninstalled.list":     "/usr/bin/other\n",
		fragments + "/.npmrc":             "BAIT",
	}
	in := input(t, files, false)
	got := Slot().Read(in)
	if got.Status != "read" || len(got.Components) != 2 || got.Components[0].Version != "2.0-3" || properties(got.Components[0])["secmon:package-state"] != "unpacked" {
		t.Fatal(got.Status)
	}
	paths := []string{"/usr/bin/example", "/usr/lib/libexample.so", "/usr/bin/other"}
	owned, err := Slot().Owned(in, paths)
	if err != nil || !slices.Equal(owned, paths[:2]) {
		t.Fatal("ownership")
	}
	checkBait(t, in, got)
	delete(files, fragments+"/libexample.md5sums")
	if _, err := Slot().Owned(in, paths); err == nil {
		t.Fatal("missing ownership proof")
	}
	files[journal+"/0003"] = "Package: example-agent\nStatus: purge ok not-installed\n"
	if result := read(in); result.Status != "read" || len(result.Components) != 1 {
		t.Fatal("journal removal")
	}
	files[journal+"/1"] = installed
	if result := read(in); result.Status == "read" || len(result.Components) != 0 {
		t.Fatal("mixed journal widths")
	}
}

func checkBait(t *testing.T, in contract.Input, got contract.Result) {
	t.Helper()
	data, err := json.Marshal(got)
	if err != nil || bytes.Contains(data, []byte("BAIT")) {
		t.Fatal("private field escaped")
	}
	for _, p := range in.Files.(*view).opened {
		if fsaccess.DeniedName(p, true) || strings.HasSuffix(p, "/tmp.i") || strings.HasSuffix(p, "/uninstalled.list") {
			t.Fatal("forbidden open")
		}
	}
}

func TestAptBaitGolden(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		in := input(t, map[string]string{systemFile: systemData, statusFile: installed,
			lists + "/BAIT_Release":                    "Origin: BAIT\nLabel: BAIT\nSuite: noble\nCodename: noble\nDate: Fri, 02 Jan 2026 12:00:00 UTC\n",
			lists + "/BAIT_main_binary-amd64_Packages": entry + "Filename: BAIT\nMaintainer: BAIT\n",
			lists + "/credentials_InRelease":           "BAIT",
		}, hidden)
		os := OSRelease().Read(in)
		checkBait(t, in, os)
		if os.Status != "read" || len(os.Components[0].Properties) != 3 {
			t.Fatal("OS fields")
		}
		got := read(in)
		checkBait(t, in, got)
		var want contract.Component
		load(t, "apt-reader/package.json", &want)
		if got.Status != "read" || len(got.Components) != 1 || got.Components[0].Purl != want.Purl || !maps.Equal(properties(got.Components[0]), properties(want)) {
			t.Fatal("golden mismatch")
		}
	}
}

func TestDpkgFailureStates(t *testing.T) {
	for _, file := range []string{statusFile, fragments + "/agent", journal + "/0001", systemFile} {
		for _, data := range []string{"", "Future: 99\n", "Package: truncated", strings.Repeat("a", 129<<10) + "\n"} {
			files := map[string]string{statusFile: installed, file: data}
			in := input(t, files, false)
			reader := Slot().Read
			if file == systemFile {
				reader = OSRelease().Read
			}
			got := reader(in)
			if got.Status == "read" || got.Status == "absent" || len(got.Components) != 0 {
				t.Fatalf("accepted invalid %s", file)
			}
		}
	}
	in := input(t, map[string]string{}, false)
	if read(in).Status != "absent" {
		t.Fatal("absent database")
	}
	in.Files.(*view).files[statusFile] = installed
	in.Files.(*view).fail = statusFile
	if got := read(in); got.Status != "unreadable" || len(got.Components) != 0 {
		t.Fatal("late failure")
	}
	in.Budget = meter{true}
	if got := read(in); got.Status != "truncated" || got.Skipped == 0 {
		t.Fatal("budget")
	}
}

func TestAptGaps(t *testing.T) {
	var headers map[string]string
	load(t, "apt/headers.json", &headers)
	files := map[string]string{systemFile: systemData, statusFile: installed}
	for _, suite := range []string{"noble", "noble-updates", "noble-security"} {
		prefix := lists + "/BAIT_dists_" + suite
		files[prefix+"_InRelease"] = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + headers[suite] + "-----BEGIN PGP SIGNATURE-----\nBAIT\n-----END PGP SIGNATURE-----\n"
		files[prefix+"_main_binary-amd64_Packages"] = entry
	}
	in := input(t, files, true)
	index := lists + "/BAIT_dists_noble_main_binary-amd64_Packages"
	header := lists + "/BAIT_dists_noble_InRelease"
	check := func(want string) {
		t.Helper()
		got := read(in)
		checkBait(t, in, got)
		if got.Status != "read" || got.Candidates != want {
			t.Fatalf("got %s %s, want %s", got.Status, got.Candidates, want)
		}
	}
	check("read")
	in.Files.(*view).denied = index
	check("unavailable")
	if properties(read(in).Components[0])["secmon:origin-evidence"] != "exact_version" {
		t.Fatal("an independent exact version was lost")
	}
	in.Files.(*view).denied = ""
	for _, p := range []string{index, header} {
		saved := files[p]
		for _, bad := range []string{"", "Future: unknown\n", strings.TrimSuffix(saved, "\n"), strings.Repeat("a", 129<<10) + "\n", strings.Replace(saved, "amd64", "arm64", 1) + "bad\n"} {
			files[p] = bad
			check("unavailable")
		}
		files[p] = saved
	}
	files[header] = headers["noble-security"]
	check("unavailable")
	files[header] = headers["noble"] + "Valid-Until: Wed, 16 Dec 2026 10:00:00 UTC\n"
	check("stale")
	files[header] = headers["noble"]
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write([]byte(entry))
	_ = z.Close()
	delete(files, index)
	files[index+".gz"] = b.String()
	check("read")
	files[index+".gz"] = b.String()[:b.Len()-1]
	check("unavailable")
}

func TestDifferentSourceVersion(t *testing.T) {
	got := read(input(t, map[string]string{
		statusFile: installed + "Source: example+source (3:1.0+build-1)\n", systemFile: systemData,
	}, true))
	const golden = "pkg:deb/ubuntu/example-agent@1.0-1?distro=ubuntu-24.04&upstream=example%2Bsource%403:1.0%2Bbuild-1"
	if got.Status != "read" || len(got.Components) != 1 || got.Components[0].Purl != golden || got.Components[0].BOMRef != golden {
		t.Fatal("source version missing from component identity")
	}
}

func TestNewPackageInJournal(t *testing.T) {
	first := strings.Replace(installed, "example-agent", "new-agent", 1)
	files := map[string]string{
		statusFile: installed, systemFile: systemData,
		journal + "/0000": strings.Replace(first, "ok installed", "ok unpacked", 1),
		journal + "/0001": strings.Replace(first, "ok installed", "ok half-configured", 1),
	}
	got := read(input(t, files, false))
	if got.Status != "read" || len(got.Components) != 2 || got.Components[1].Name != "new-agent" ||
		properties(got.Components[1])["secmon:package-state"] != "half-configured" {
		t.Fatal("lost journal-only package")
	}
}

func TestDistributionIdentity(t *testing.T) {
	files := map[string]string{
		statusFile: strings.ReplaceAll(installed+" \t\n"+strings.Replace(installed, "example-agent", "second", 1), "\n", "\r\n"),
		systemFile: "  ID=Debian \r\n \t\r\nVERSION_ID = \"12\" ",
	}
	in := input(t, files, false)
	got := read(in)
	if got.Status != "read" || len(got.Components) != 2 || got.Components[0].Purl != "pkg:deb/debian/example-agent@1.0-1?distro=debian-12&upstream=example-agent" {
		t.Fatal("package identity changed with whitespace")
	}
	files[systemFile] = "ID=debian\nVERSION_ID=invalid\n"
	got = read(in)
	if got.Status != "read" || len(got.Components) != 2 || got.Components[0].Purl != "pkg:deb/debian/example-agent@1.0-1?upstream=example-agent" {
		t.Fatal("missing namespace")
	}
	delete(files, systemFile)
	if got := read(in); got.Status != "unreadable" || len(got.Components) != 0 {
		t.Fatal("reported packages without an OS identity")
	}
}

func TestLongEpoch(t *testing.T) {
	const font = "Package: fonts-sil-gentium\nArchitecture: all\nVersion: 20081126:1.03-4\n"
	files := map[string]string{
		systemFile: systemData, statusFile: font + "Status: install ok installed\n\n" + installed,
		lists + "/archive_dists_noble_main_binary-amd64_Packages": font + "\n" + entry,
		lists + "/archive_dists_noble_Release":                    "Origin: Ubuntu\nLabel: Ubuntu\nSuite: noble\nCodename: noble\nDate: Fri, 02 Jan 2026 12:00:00 UTC\n",
	}
	got := read(input(t, files, false))
	if got.Status != "read" || len(got.Components) != 2 || got.Components[0].Version != "20081126:1.03-4" {
		t.Fatal("lost installed package with a long epoch")
	}
	for _, c := range got.Components {
		if properties(c)["secmon:origin-evidence"] != "exact_version" {
			t.Fatal("lost evidence from the package index")
		}
	}
}

func TestIsolateParagraphs(t *testing.T) {
	legacy := strings.NewReplacer("1.0-1", "v1.0-1", "example-agent", "legacy").Replace(installed)
	for _, bad := range []string{"broken\n", "Package: x\n", entry + "Version: 1.2\n", entry + " invalid\n", "Package: " + strings.Repeat("x", 321) + "\n"} {
		files := map[string]string{
			statusFile: installed + "\n" + bad + "\n" + legacy, systemFile: systemData,
			lists + "/archive_dists_noble_main_binary-amd64_Packages": entry + "\n" + bad + "\n" + legacy,
			lists + "/archive_dists_noble_Release":                    "Origin: Ubuntu\nLabel: Ubuntu\nSuite: noble\nCodename: noble\nDate: Fri, 02 Jan 2026 12:00:00 UTC\n",
		}
		in := input(t, files, false)
		got := read(in)
		if got.Status != "partial" || got.Skipped != 1 || len(got.Components) != 2 || got.Components[1].Version != "v1.0-1" {
			t.Fatal("damaged paragraph lost adjacent packages")
		}
		for _, c := range got.Components {
			if properties(c)["secmon:origin-evidence"] != "exact_version" {
				t.Fatal("lost unrelated index evidence")
			}
		}
		if _, err := owned(in, nil); err == nil {
			t.Fatal("incomplete ownership proof")
		}
	}
}

func TestContainerImageEvidence(t *testing.T) {
	files := map[string]string{systemFile: systemData, fragments + "/agent": strings.Replace(entry, "1.0-1", "1.0-1ubuntu1", 1)}
	in := input(t, files, true)
	in.Slot = identity.SlotKey(strings.Repeat("a", 64))
	got := read(in)
	if got.Status != "read" || len(got.Components) != 1 || properties(got.Components[0])["secmon:origin-evidence"] != "image_package_db" {
		t.Fatal("image evidence")
	}
	in.Slot = identity.Host
	if properties(read(in).Components[0])["secmon:package-origin"] != "unknown" {
		t.Fatal("no image fallback on host")
	}
}
