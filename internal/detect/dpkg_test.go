package detect

import (
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

func installedEntry(name, arch, version, extra string) string {
	return "Package: " + name + "\nStatus: install ok installed\nArchitecture: " + arch + "\n" + extra + "Version: " + version + "\n"
}

// writeJournal puts entries into the journal of dpkg below root, by name.
func writeJournal(t *testing.T, root string, entries map[string]string) {
	t.Helper()
	for name, content := range entries {
		writeFile(t, root, filepath.Join(dpkgJournalDir, name), content)
	}
}

func dpkgLines(packages []debPackage) []string {
	var lines []string
	for _, pkg := range packages {
		line := pkg.Name + ":" + pkg.Arch + " " + pkg.Version
		if pkg.State != "" {
			line += " " + pkg.State
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	return lines
}

// After a stop of dpkg the status file still shows the state from before its call; the
// journal holds the state since, entry by entry, and stands over the status file as
// dpkg-query reads them. A stop at the end of the unpacking leaves "install reinstreq
// unpacked" at the new version in the journal and "install ok installed" at the old one in
// the status file (dpkg 1.22, Ubuntu 24.04).
func TestTheJournalStandsOverTheStatusFile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, dpkgStatusPath, strings.Join([]string{
		installedEntry("openssl", "amd64", "3.0.13-0ubuntu3.4", "Multi-Arch: foreign\n"),
		installedEntry("libfoo1", "amd64", "1.0", "Multi-Arch: same\n"),
		installedEntry("libfoo1", "i386", "1.0", "Multi-Arch: same\n"),
		installedEntry("libbar1", "amd64", "2.0", ""),
		installedEntry("zlib1g", "amd64", "1:1.3", ""),
	}, "\n"))
	// The status file alone: the state before the call.
	packages, status, _ := readDpkgStatus(fsaccess.OS{}, root)
	if status != StatusRead {
		t.Fatalf("status file alone: %s", status)
	}
	expectLines(t, dpkgLines(packages), "libbar1:amd64 2.0", "libfoo1:amd64 1.0", "libfoo1:i386 1.0",
		"openssl:amd64 3.0.13-0ubuntu3.4", "zlib1g:amd64 1:1.3")

	writeJournal(t, root, map[string]string{
		"0000": "Package: openssl\nStatus: install reinstreq half-configured\nArchitecture: amd64\nMulti-Arch: foreign\nVersion: 3.0.13-0ubuntu3.4\n",
		"0001": "Package: openssl\nStatus: install reinstreq half-installed\nArchitecture: amd64\nMulti-Arch: foreign\nVersion: 3.0.13-0ubuntu3.4\n",
		"0002": "Package: openssl\nStatus: install reinstreq unpacked\nArchitecture: amd64\nMulti-Arch: foreign\nVersion: 3.0.13-0ubuntu3.5\n",
		"0003": "Package: libfoo1\nStatus: purge ok not-installed\nArchitecture: i386\nMulti-Arch: same\n",
		"0004": "Package: libbar1\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 2.0\n",
		// A new package, half installed by the stopped call.
		"0005": "Package: libnew1\nStatus: install ok half-installed\nArchitecture: amd64\nVersion: 0.9\n",
		// What dpkg was writing when it stopped: not part of the journal.
		"tmp.i": "Package: zlib1g\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 9:9\n",
	})
	packages, status, skipped := readDpkgStatus(fsaccess.OS{}, root)
	if status != StatusRead || skipped != 0 {
		t.Fatalf("with the journal: %s, %d skipped", status, skipped)
	}
	expectLines(t, dpkgLines(packages), "libfoo1:amd64 1.0", "libnew1:amd64 0.9 half-installed",
		"openssl:amd64 3.0.13-0ubuntu3.5 reinst-required", "zlib1g:amd64 1:1.3")

	// In the document: the version dpkg lists, with its state, so that the platform takes no
	// all-clear from it.
	components, _ := debComponents(&osRelease{ID: "ubuntu", VersionID: "24.04"}, packages, nil)
	for _, component := range components {
		if component.Name != "openssl" {
			continue
		}
		state := ""
		for _, property := range component.Properties {
			if property.Name == PropPackageState {
				state = property.Value
			}
		}
		if component.Version != "3.0.13-0ubuntu3.5" || state != "reinst-required" ||
			!strings.HasPrefix(component.Purl, "pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.5?") {
			t.Errorf("openssl: %+v", component)
		}
	}
}

// The states a stopped update leaves, as dpkg-query -l abbreviates them: iHR (half
// installed, to be reinstalled), iFR (half configured, to be reinstalled), iUR (unpacked, to
// be reinstalled), and the same without the mark. The status file says installed at the old
// version; reported are the version and the state of the journal.
func TestEveryStateOfAStoppedUpdateComesFromTheJournal(t *testing.T) {
	cases := map[string]struct{ status, state string }{
		"iHR": {"install reinstreq half-installed", "reinst-required"},
		"iFR": {"install reinstreq half-configured", "reinst-required"},
		"iUR": {"install reinstreq unpacked", "reinst-required"},
		"iH":  {"install ok half-installed", "half-installed"},
		"iF":  {"install ok half-configured", "half-configured"},
		"iU":  {"install ok unpacked", "unpacked"},
		"iW":  {"install ok triggers-awaited", "triggers-awaited"},
		"it":  {"install ok triggers-pending", "triggers-pending"},
		"ii":  {"install ok installed", ""},
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, dpkgStatusPath, installedEntry("openssl", "amd64", "3.0.13-0ubuntu3.4", "")+
				"\n"+installedEntry("curl", "amd64", "8.5.0-2ubuntu10.4", ""))
			writeJournal(t, root, map[string]string{
				"0000": "Package: openssl\nStatus: " + item.status + "\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.5\nDescription: secure sockets\n with a continuation\n",
			})
			packages, status, _ := readDpkgStatus(fsaccess.OS{}, root)
			want := "openssl:amd64 3.0.13-0ubuntu3.5"
			if item.state != "" {
				want += " " + item.state
			}
			if status != StatusRead {
				t.Fatalf("status %s", status)
			}
			expectLines(t, dpkgLines(packages), "curl:amd64 8.5.0-2ubuntu10.4", want)
		})
	}
}

// An entry of the journal takes the place dpkg gives it: the one instance of a package
// whatever its architecture (a change between all and the native one), the instance of its
// architecture for Multi-Arch: same, and with more than one instance (configuration files
// only count too) the one of its architecture.
func TestAnEntryOfTheJournalTakesThePlaceDpkgGivesIt(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, dpkgStatusPath, strings.Join([]string{
		installedEntry("tool", "amd64", "1.0", ""),
		installedEntry("libx1", "amd64", "1.0", "Multi-Arch: same\n"),
		installedEntry("liby1", "amd64", "1.0", "Multi-Arch: same\n"),
		installedEntry("liby1", "i386", "1.0", "Multi-Arch: same\n"),
		"Package: kept\nStatus: deinstall ok config-files\nArchitecture: i386\nVersion: 1.0\n",
		installedEntry("kept", "amd64", "1.0", ""),
		installedEntry("cross", "i386", "2.0", ""),
	}, "\n"))
	writeJournal(t, root, map[string]string{
		"0000": "Package: tool\nStatus: install reinstreq half-installed\nArchitecture: all\nVersion: 1.0\n",
		"0001": "Package: libx1\nStatus: install ok unpacked\nArchitecture: i386\nVersion: 1.1\nMulti-Arch: same\n",
		"0002": "Package: liby1\nStatus: install ok half-configured\nArchitecture: i386\nVersion: 1.1\nMulti-Arch: same\n",
		"0003": "Package: kept\nStatus: install ok unpacked\nArchitecture: i386\nVersion: 1.1\n",
		// A cross-grade from i386 to amd64 of a package that is not Multi-Arch: same.
		"0004": "Package: cross\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 2.1\n",
	})
	packages, status, skipped := readDpkgStatus(fsaccess.OS{}, root)
	if status != StatusRead || skipped != 0 {
		t.Fatalf("%s, %d skipped", status, skipped)
	}
	expectLines(t, dpkgLines(packages),
		"cross:amd64 2.1 unpacked",
		"kept:amd64 1.0", "kept:i386 1.1 unpacked",
		"libx1:amd64 1.0", "libx1:i386 1.1 unpacked",
		"liby1:amd64 1.0", "liby1:i386 1.1 half-configured",
		"tool:all 1.0 reinst-required")
	// Multi-Arch: same names the architecture in the package URL, so that both instances stay.
	components, _ := debComponents(&osRelease{ID: "debian", VersionID: "12"}, packages, nil)
	var purls []string
	for _, component := range components {
		if component.Name == "libx1" {
			purls = append(purls, component.Purl)
		}
	}
	expectLines(t, purls,
		"pkg:deb/debian/libx1@1.0?arch=amd64&distro=debian-12&upstream=libx1",
		"pkg:deb/debian/libx1@1.1?arch=i386&distro=debian-12&upstream=libx1")
}

// A journal that cannot be read, or one dpkg would not read either, makes the package
// database not read: nothing is reported, never the older state of the status file alone,
// and the status says why. The platform then keeps what it knew and shows the target.
func TestAJournalThatCannotBeReadReportsNothing(t *testing.T) {
	entry := "Package: openssl\nStatus: install reinstreq unpacked\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.5\n"
	big := func(size int) string { return entry + "Description: x\n " + strings.Repeat("x", size) + "\n" }
	cases := map[string]struct {
		prepare func(t *testing.T, root string)
		want    string
	}{
		"a name of 11 digits": {func(t *testing.T, root string) {
			writeJournal(t, root, map[string]string{"00000000001": entry})
		}, StatusInvalid},
		"names of two lengths": {func(t *testing.T, root string) {
			writeJournal(t, root, map[string]string{"0000": entry, "00001": entry})
		}, StatusInvalid},
		"an entry without a name": {func(t *testing.T, root string) {
			writeJournal(t, root, map[string]string{"0000": "Status: install ok installed\nArchitecture: amd64\nVersion: 1\n"})
		}, StatusInvalid},
		"binary garbage": {func(t *testing.T, root string) {
			writeJournal(t, root, map[string]string{"0000": "\x00\x01\x02\xff\xfe garbage\n\x7fELF\x02\x01\n"})
		}, StatusInvalid},
		"a status of other words": {func(t *testing.T, root string) {
			writeJournal(t, root, map[string]string{"0000": "Package: openssl\nStatus: install ok configured\nArchitecture: amd64\nVersion: 1\n"})
		}, StatusInvalid},
		"a name outside the form": {func(t *testing.T, root string) {
			writeJournal(t, root, map[string]string{"0000": "Package: openssl; rm -rf /\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n"})
		}, StatusInvalid},
		"an installed entry without architecture": {func(t *testing.T, root string) {
			writeJournal(t, root, map[string]string{"0000": "Package: openssl\nStatus: install ok unpacked\nVersion: 1\n"})
		}, StatusInvalid},
		"an entry over 1 MiB": {func(t *testing.T, root string) {
			writeJournal(t, root, map[string]string{"0000": big(maxJournalEntryBytes)})
		}, StatusTooLarge},
		"more than 16 MiB together": {func(t *testing.T, root string) {
			entries := map[string]string{}
			for index := 0; index < 17; index++ {
				entries[fmt.Sprintf("%04d", index)] = big(maxJournalEntryBytes - 1024)
			}
			writeJournal(t, root, entries)
		}, StatusTooLarge},
		"more than 4096 entries": {func(t *testing.T, root string) {
			entries := map[string]string{}
			for index := 0; index <= maxJournalEntries; index++ {
				entries[fmt.Sprintf("%05d", index)] = entry
			}
			writeJournal(t, root, entries)
		}, StatusTooLarge},
		"an entry that is a directory": {func(t *testing.T, root string) {
			if err := os.MkdirAll(filepath.Join(root, dpkgJournalDir, "0000"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, StatusUnreadable},
		"an entry that is a link": {func(t *testing.T, root string) {
			target := writeFile(t, root, "/elsewhere", entry)
			if err := os.MkdirAll(filepath.Join(root, dpkgJournalDir), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(root, dpkgJournalDir, "0000")); err != nil {
				t.Fatal(err)
			}
		}, StatusUnreadable},
		"an entry that is a pipe": {func(t *testing.T, root string) {
			if err := os.MkdirAll(filepath.Join(root, dpkgJournalDir), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(filepath.Join(root, dpkgJournalDir, "0000"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, StatusUnreadable},
		"a journal that is not a directory": {func(t *testing.T, root string) {
			writeFile(t, root, dpkgJournalDir, entry)
		}, StatusUnreadable},
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, dpkgStatusPath, installedEntry("openssl", "amd64", "3.0.13-0ubuntu3.4", ""))
			item.prepare(t, root)
			packages, status, skipped := readDpkgStatus(fsaccess.OS{}, root)
			if status != item.want || packages != nil || skipped != 0 {
				t.Errorf("%s, %d skipped, packages %v; expected %s and nothing", status, skipped, dpkgLines(packages), item.want)
			}
		})
	}
}

// What dpkg writes and the collector does not take over: an empty journal or one with only
// the entry dpkg was writing is no journal; an entry with a version outside the form is
// counted, and its package is not reported at all (not at the version of the status file).
func TestJournalEntriesThatAreNotTakenOver(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, dpkgStatusPath, installedEntry("openssl", "amd64", "3.0.13-0ubuntu3.4", "")+"\n"+
		installedEntry("curl", "amd64", "8.5.0-2ubuntu10.4", ""))
	if err := os.MkdirAll(filepath.Join(root, dpkgJournalDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if packages, status, _ := readDpkgStatus(fsaccess.OS{}, root); status != StatusRead || len(packages) != 2 {
		t.Fatalf("an empty journal: %s %v", status, dpkgLines(packages))
	}
	writeJournal(t, root, map[string]string{"tmp.i": "Package: openssl\nStatus: garbage\n", "0000.old": "garbage"})
	if packages, status, _ := readDpkgStatus(fsaccess.OS{}, root); status != StatusRead || len(packages) != 2 {
		t.Fatalf("names of other forms: %s %v", status, dpkgLines(packages))
	}
	writeJournal(t, root, map[string]string{
		"0000": "Package: openssl\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 3.0.13 $(id)\n",
	})
	packages, status, skipped := readDpkgStatus(fsaccess.OS{}, root)
	if status != StatusTruncated || skipped != 1 {
		t.Fatalf("%s, %d skipped", status, skipped)
	}
	expectLines(t, dpkgLines(packages), "curl:amd64 8.5.0-2ubuntu10.4")
}

// A status file that names an instance twice is not one dpkg wrote: nothing is reported.
func TestAStatusFileWithAnInstanceTwiceIsInvalid(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, dpkgStatusPath, installedEntry("openssl", "amd64", "3.0.13-0ubuntu3.4", "")+"\n"+
		installedEntry("openssl", "amd64", "3.0.13-0ubuntu3.5", ""))
	if packages, status, _ := readDpkgStatus(fsaccess.OS{}, root); status != StatusInvalid || packages != nil {
		t.Errorf("%s %v", status, dpkgLines(packages))
	}
}

// movingFS imitates dpkg taking its journal in while the collector reads it: when the
// collector opens the first entry, dpkg writes the new status file (a new file put in
// place) and removes the entries. times: how often it does so.
type movingFS struct {
	fsaccess.OS
	t     *testing.T
	root  string
	merge string
	times int
}

func (m *movingFS) Open(path string) (io.ReadCloser, error) {
	if m.times > 0 && strings.HasPrefix(path, DpkgJournalDir(m.root)+"/") {
		m.times--
		status := filepath.Join(m.root, dpkgStatusPath)
		if err := os.WriteFile(status+"-new", []byte(m.merge), 0o644); err != nil {
			m.t.Fatal(err)
		}
		if err := os.Rename(status+"-new", status); err != nil {
			m.t.Fatal(err)
		}
		names, _ := os.ReadDir(DpkgJournalDir(m.root))
		for _, name := range names {
			if err := os.Remove(filepath.Join(DpkgJournalDir(m.root), name.Name())); err != nil {
				m.t.Fatal(err)
			}
		}
		if m.times > 0 {
			// dpkg runs again and writes a new journal at once.
			writeJournal(m.t, m.root, map[string]string{"0000": "Package: openssl\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.6\n"})
		}
	}
	return m.OS.Open(path)
}

// dpkg takes the journal in while it is read: the collector reads once more and reports
// the new state. When that happens on the second reading too, the database counts as not
// read, never as a mix of an old status file and a newer journal.
func TestTheDatabaseIsReadAgainWhenDpkgTakesTheJournalIn(t *testing.T) {
	for _, times := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d times", times), func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, dpkgStatusPath, installedEntry("openssl", "amd64", "3.0.13-0ubuntu3.4", ""))
			writeJournal(t, root, map[string]string{"0000": "Package: openssl\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.5\n"})
			files := &movingFS{t: t, root: root, merge: installedEntry("openssl", "amd64", "3.0.13-0ubuntu3.5", ""), times: times}
			packages, status, _ := readDpkgStatus(files, root)
			switch times {
			case 1:
				if status != StatusRead {
					t.Fatalf("status %s", status)
				}
				expectLines(t, dpkgLines(packages), "openssl:amd64 3.0.13-0ubuntu3.5")
			default:
				if status != StatusUnreadable || packages != nil {
					t.Errorf("%s %v", status, dpkgLines(packages))
				}
			}
		})
	}
}

// boundFS imitates a unit that binds the status file itself into its namespace: the path keeps
// leading to the file that was there when the unit started, also after dpkg has put a new
// status file in place (the old one then has no name left). takeIn, if set, lets dpkg take its
// journal in when the collector opens the first entry of the journal.
type boundFS struct {
	fsaccess.OS
	t      *testing.T
	root   string
	bound  *os.File
	takeIn func()
}

func (b *boundFS) Stat(path string) (fsaccess.Info, error) {
	if path == filepath.Join(b.root, dpkgStatusPath) {
		info, err := b.bound.Stat()
		if err != nil {
			return fsaccess.Info{}, err
		}
		return fsaccess.InfoOf(info), nil
	}
	return b.OS.Stat(path)
}

type boundFile struct {
	*io.SectionReader
	file *os.File
}

func (f boundFile) Close() error                 { return nil }
func (f boundFile) Stat() (iofs.FileInfo, error) { return f.file.Stat() }

func (b *boundFS) Open(path string) (io.ReadCloser, error) {
	if path == filepath.Join(b.root, dpkgStatusPath) {
		info, err := b.bound.Stat()
		if err != nil {
			return nil, err
		}
		return boundFile{SectionReader: io.NewSectionReader(b.bound, 0, info.Size()), file: b.bound}, nil
	}
	if b.takeIn != nil && strings.HasPrefix(path, DpkgJournalDir(b.root)+"/") {
		takeIn := b.takeIn
		b.takeIn = nil
		takeIn()
	}
	return b.OS.Open(path)
}

// dpkg takes its journal in while the status file is bound in as a file: the path keeps
// leading to the replaced file. Reading again would read it again; the collector sees that
// the file has no name left and reports the database as unreadable, never the older state
// or a mix of the older status file and a newer journal as read. Bound as a directory (the
// unit does that), the path leads to the new file, and the second reading is the new state.
func TestAStatusFileReplacedUnderABindIsNeverReadAsTheState(t *testing.T) {
	setUp := func(t *testing.T) (string, func()) {
		root := t.TempDir()
		writeFile(t, root, dpkgStatusPath, installedEntry("openssl", "amd64", "3.0.13-0ubuntu3.4", "")+"\n"+
			installedEntry("curl", "amd64", "8.5.0-2ubuntu10.4", ""))
		writeJournal(t, root, map[string]string{"0000": "Package: openssl\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.5\n"})
		takeIn := func() {
			status := filepath.Join(root, dpkgStatusPath)
			merged := installedEntry("openssl", "amd64", "3.0.13-0ubuntu3.5", "") + "\n" + installedEntry("curl", "amd64", "8.5.0-2ubuntu10.4", "")
			if err := os.WriteFile(status+"-new", []byte(merged), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(status+"-new", status); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(DpkgJournalDir(root), "0000")); err != nil {
				t.Fatal(err)
			}
		}
		return root, takeIn
	}
	bind := func(t *testing.T, root string) *os.File {
		file, err := os.Open(filepath.Join(root, dpkgStatusPath))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { file.Close() })
		return file
	}

	t.Run("nothing moves", func(t *testing.T) {
		root, _ := setUp(t)
		packages, status, _ := readDpkgStatus(&boundFS{t: t, root: root, bound: bind(t, root)}, root)
		if status != StatusRead {
			t.Fatalf("status %s", status)
		}
		expectLines(t, dpkgLines(packages), "curl:amd64 8.5.0-2ubuntu10.4", "openssl:amd64 3.0.13-0ubuntu3.5 unpacked")
	})
	t.Run("taken in before the run", func(t *testing.T) {
		root, takeIn := setUp(t)
		files := &boundFS{t: t, root: root, bound: bind(t, root)}
		takeIn()
		if packages, status, _ := readDpkgStatus(files, root); status != StatusUnreadable || packages != nil {
			t.Errorf("the older state: %s %v", status, dpkgLines(packages))
		}
		// dpkg runs again and writes a new journal: still not a mix of both.
		writeJournal(t, root, map[string]string{"0000": "Package: curl\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 8.5.0-2ubuntu10.5\n"})
		if packages, status, _ := readDpkgStatus(files, root); status != StatusUnreadable || packages != nil {
			t.Errorf("a mix: %s %v", status, dpkgLines(packages))
		}
	})
	t.Run("taken in while it is read", func(t *testing.T) {
		root, takeIn := setUp(t)
		files := &boundFS{t: t, root: root, bound: bind(t, root), takeIn: takeIn}
		if packages, status, _ := readDpkgStatus(files, root); status != StatusUnreadable || packages != nil {
			t.Errorf("%s %v", status, dpkgLines(packages))
		}
	})
	t.Run("bound as a directory", func(t *testing.T) {
		root, takeIn := setUp(t)
		// The plain file system is the directory bound in: the path leads to the new file.
		packages, status, _ := readDpkgStatus(&takingInFS{root: root, takeIn: takeIn}, root)
		if status != StatusRead {
			t.Fatalf("status %s", status)
		}
		expectLines(t, dpkgLines(packages), "curl:amd64 8.5.0-2ubuntu10.4", "openssl:amd64 3.0.13-0ubuntu3.5")
	})
}

// takingInFS lets dpkg take its journal in once, when the collector opens the first entry.
type takingInFS struct {
	fsaccess.OS
	root   string
	takeIn func()
}

func (f *takingInFS) Open(path string) (io.ReadCloser, error) {
	if f.takeIn != nil && strings.HasPrefix(path, DpkgJournalDir(f.root)+"/") {
		takeIn := f.takeIn
		f.takeIn = nil
		takeIn()
	}
	return f.OS.Open(path)
}

// Through the guard of the collector: the journal is on the fixed list, its entries with
// names of digits only; nothing else in the directory is opened, and of an entry only name,
// architecture, version, source and state are taken over.
func TestTheGuardLetsTheJournalThroughAndNothingElse(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/etc/os-release", "ID=ubuntu\nVERSION_ID=24.04\n")
	writeFile(t, root, dpkgStatusPath, installedEntry("openssl", "amd64", "3.0.13-0ubuntu3.4", ""))
	writeJournal(t, root, map[string]string{
		"0000":   "Package: openssl\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.5\nMaintainer: MARKER-maintainer\nConffiles:\n /etc/MARKER-conffile 0123\nDescription: MARKER-description\n Package: MARKER-continuation\n Version: 9\n",
		"tmp.i":  "Package: MARKER-tmp\n",
		"0001.x": "Package: MARKER-other\n",
	})
	guard := fsaccess.NewGuard(fsaccess.OS{})
	options := Options{SystemRoot: root}
	cfg := &config.Config{}
	AllowPaths(guard, cfg, options)
	document, targets := Collect(t.Context(), cfg, guard, options)
	expectLines(t, targetLines(targets), "os-release os_release read ref=os",
		"packages package_database read prefix=pkg:deb/ indexes=unavailable")
	versions := map[string]string{}
	for _, component := range document.Components {
		versions[component.Name] = component.Version
	}
	if len(versions) != 2 || versions["openssl"] != "3.0.13-0ubuntu3.5" {
		t.Errorf("components: %+v", document.Components)
	}
	for _, path := range guard.Opened() {
		if strings.HasSuffix(path, "tmp.i") || strings.HasSuffix(path, ".x") {
			t.Errorf("opened %s", path)
		}
	}
	for _, path := range []string{"tmp.i", "0001.x"} {
		if _, err := guard.Open(filepath.Join(DpkgJournalDir(root), path)); !errors.Is(err, fsaccess.ErrDenied) {
			t.Errorf("%s can be opened: %v", path, err)
		}
	}
	encoded, err := bom.Encode(document)
	if err != nil || strings.Contains(string(encoded), "MARKER") {
		t.Errorf("a marker got out (%v): %s", err, encoded)
	}
}

// A package that gives no component of its own (its package URL another one gave already, or
// one too long) is counted, and the package database is then not reported as read completely.
func TestAPackageWithoutAComponentOfItsOwnIsCounted(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/etc/os-release", "ID=ubuntu\nVERSION_ID=24.04\n")
	writeFile(t, root, dpkgStatusPath, installedEntry("tool", "amd64", "1.0", "")+"\n"+
		installedEntry("tool", "i386", "1.0", "")+"\n"+
		installedEntry("long", "amd64", "1."+strings.Repeat("0", 3000), "")+"\n"+
		installedEntry("curl", "amd64", "8.5.0-2ubuntu10.4", ""))
	guard := fsaccess.NewGuard(fsaccess.OS{})
	options := Options{SystemRoot: root}
	cfg := &config.Config{}
	AllowPaths(guard, cfg, options)
	document, targets := Collect(t.Context(), cfg, guard, options)
	expectLines(t, targetLines(targets), "os-release os_release read ref=os",
		"packages package_database truncated prefix=pkg:deb/ skipped=2 indexes=unavailable")
	names := map[string]int{}
	for _, component := range document.Components {
		names[component.Name]++
	}
	if names["tool"] != 1 || names["curl"] != 1 || names["long"] != 0 {
		t.Errorf("components: %v", names)
	}
}
