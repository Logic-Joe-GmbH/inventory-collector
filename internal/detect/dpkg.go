package detect

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

// The package database of dpkg is its status file and, over it, its journal.
//
// dpkg writes every change of a call to its journal first, one file per change in
// /var/lib/dpkg/updates, and takes the journal into the status file only when the call ends
// (or after a number of entries). After a call that stopped (a power cut, a killed apt, an
// update that failed while it unpacked), the status file still shows the state from before
// that call until the next call of dpkg that writes takes the journal in. dpkg-query and apt
// read the status file and then the entries of the journal in their order, each entry
// standing for the whole entry of its package; the collector reads them the same way.
// Without the journal it would report the version from before the stopped call, without
// the state of the package, and nothing would show that.

var dpkgJournalDir = "/var/lib/dpkg/updates"

const (
	// Bounds of the journal: dpkg takes it in after a few hundred entries of a few KiB each.
	maxJournalEntries    = 4096
	maxJournalEntryBytes = 1 << 20
	maxJournalBytes      = 16 << 20
	// dpkg names its entries with digits, all of one length and at most ten; it refuses a
	// journal with other names of digits, and so does the collector.
	maxJournalNameDigits = 10
	// maxDpkgEntries bounds the instances the status file may name (a real one names a few
	// thousand); more are not read at all, and the database counts as too large.
	maxDpkgEntries = 200_000
)

// DpkgJournalDir is the directory of the journal of dpkg below root.
func DpkgJournalDir(root string) string { return filepath.Join(root, dpkgJournalDir) }

// IsDpkgJournalName accepts the names of the entries of the journal: digits only. Other
// names in the directory (tmp.i, the entry dpkg is writing, which it does not read either)
// are never opened.
func IsDpkgJournalName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// The fields of an entry the collector reads; everything else in it is skipped.
var dpkgFields = []string{"Package", "Status", "Version", "Architecture", "Multi-Arch", "Source"}

// eachDpkgEntry hands every entry (paragraph) of a file in the format of the package
// database to fn: the fields above as far as the entry has them, for every entry that has
// a line at all. Continuation lines (a space or tab first) belong to the field above them.
func eachDpkgEntry(reader io.Reader, fn func(fields map[string]string)) error {
	current, content := map[string]string{}, false
	flush := func() {
		if content {
			fn(current)
		}
		current, content = map[string]string{}, false
	}
	err := eachLine(reader, func(line []byte) error {
		if len(bytes.TrimSpace(line)) == 0 {
			flush()
			return nil
		}
		content = true
		if line[0] == ' ' || line[0] == '\t' {
			return nil
		}
		for _, key := range dpkgFields {
			if value, ok := field(line, key); ok {
				current[key] = value
			}
		}
		return nil
	})
	flush()
	return err
}

// debPackageOf takes over an installed package; ok is false for one whose name, version,
// architecture or source does not have the expected form.
func debPackageOf(fields map[string]string, state string) (debPackage, bool) {
	pkg := debPackage{
		Name: fields["Package"], Version: fields["Version"], Arch: fields["Architecture"],
		MultiArchSame: fields["Multi-Arch"] == "same", State: state,
	}
	pkg.Source, pkg.SourceVer = pkg.Name, pkg.Version
	if source := fields["Source"]; source != "" {
		name, rest, _ := strings.Cut(source, " ")
		pkg.Source = name
		if version := strings.Trim(strings.TrimSpace(rest), "()"); version != "" {
			pkg.SourceVer = version
		}
	}
	ok := debNamePattern.MatchString(pkg.Name) && debVersion.MatchString(pkg.Version) &&
		debArchPattern.MatchString(pkg.Arch) && debNamePattern.MatchString(pkg.Source) &&
		debVersion.MatchString(pkg.SourceVer)
	return pkg, ok
}

type dpkgSlotKind int

const (
	// slotInstalled: installed in some state, taken over.
	slotInstalled dpkgSlotKind = iota
	// slotConfigFiles: removed, only the configuration files are left. Not installed
	// software, but an instance where dpkg counts instances.
	slotConfigFiles
	// slotSkipped: listed as installed, but not taken over (a word of the status or a
	// value outside the expected form). It is counted.
	slotSkipped
)

// dpkgSlot is one instance of a package as dpkg counts them, by name and architecture.
type dpkgSlot struct {
	kind      dpkgSlotKind
	pkg       debPackage
	multiArch string // the field Multi-Arch, for the place of an entry of the journal
}

// dpkgDatabase is the state of the package database while it is read.
type dpkgDatabase struct {
	slots map[string]dpkgSlot // name + ":" + architecture
	// byName: the keys of the slots of a package; order: keys in the order they first came.
	byName  map[string]map[string]bool
	order   []string
	ordered map[string]bool
	// skippedWithoutSlot: entries of the status file listed as installed whose name or
	// architecture does not have the expected form.
	skippedWithoutSlot int
	// twice: the status file names an instance twice; tooMany: more than maxDpkgEntries.
	twice, tooMany bool
}

func newDpkgDatabase() *dpkgDatabase {
	return &dpkgDatabase{slots: map[string]dpkgSlot{}, byName: map[string]map[string]bool{}, ordered: map[string]bool{}}
}

func slotKey(name, arch string) string { return name + ":" + arch }

func (db *dpkgDatabase) put(name, arch string, slot dpkgSlot) {
	key := slotKey(name, arch)
	db.slots[key] = slot
	if db.byName[name] == nil {
		db.byName[name] = map[string]bool{}
	}
	db.byName[name][key] = true
	if !db.ordered[key] {
		db.ordered[key] = true
		db.order = append(db.order, key)
	}
}

func (db *dpkgDatabase) remove(name, key string) {
	delete(db.slots, key)
	delete(db.byName[name], key)
}

// fromStatus takes over one entry of the status file.
func (db *dpkgDatabase) fromStatus(fields map[string]string) {
	if len(fields) == 0 {
		return // an entry without any field the collector reads
	}
	name, arch := fields["Package"], fields["Architecture"]
	installed, state, known := dpkgState(fields["Status"])
	configFiles := known && !installed && strings.HasSuffix(fields["Status"], " config-files")
	if known && !installed && !configFiles {
		return // not-installed: a selection, no instance
	}
	if !debNamePattern.MatchString(name) || !debArchPattern.MatchString(arch) {
		if !configFiles {
			db.skippedWithoutSlot++
		}
		return
	}
	if _, seen := db.slots[slotKey(name, arch)]; seen {
		db.twice = true
		return
	}
	if len(db.slots) >= maxDpkgEntries {
		db.tooMany = true
		return
	}
	slot := dpkgSlot{kind: slotSkipped, multiArch: fields["Multi-Arch"]}
	switch {
	case configFiles:
		slot.kind = slotConfigFiles
	case known:
		if pkg, ok := debPackageOf(fields, state); ok {
			slot.kind, slot.pkg = slotInstalled, pkg
		}
	}
	db.put(name, arch, slot)
}

// fromJournal lays one entry of the journal over the database. It takes the place dpkg gives
// it: when the package has exactly one instance, that one, whatever its architecture (a
// change between all and the native one), unless both are Multi-Arch: same; otherwise the
// one of its architecture. Instances with configuration files only count too. ok is false
// for an entry dpkg does not read either (no name, an architecture or a status outside the
// form): the journal is then not read, and the database with it.
func (db *dpkgDatabase) fromJournal(fields map[string]string) (ok bool) {
	name, arch, multiArch := fields["Package"], fields["Architecture"], fields["Multi-Arch"]
	if !debNamePattern.MatchString(name) || (arch != "" && !debArchPattern.MatchString(arch)) {
		return false
	}
	installed, state, known := dpkgState(fields["Status"])
	if !known {
		return false
	}
	key := slotKey(name, arch)
	if instances := db.byName[name]; len(instances) == 1 {
		for only := range instances {
			if db.slots[only].multiArch != "same" || multiArch != "same" {
				key = only
			}
		}
	}
	db.remove(name, key)
	if !installed {
		if strings.HasSuffix(fields["Status"], " config-files") && arch != "" {
			db.put(name, arch, dpkgSlot{kind: slotConfigFiles, multiArch: multiArch})
		}
		return true
	}
	if arch == "" {
		return false // an installed package always names its architecture
	}
	slot := dpkgSlot{kind: slotSkipped, multiArch: multiArch}
	if pkg, taken := debPackageOf(fields, state); taken {
		slot.kind, slot.pkg = slotInstalled, pkg
	}
	db.put(name, arch, slot)
	return true
}

// result: the installed packages in the order they first came, and how many installed
// ones were not taken over.
func (db *dpkgDatabase) result() (packages []debPackage, skipped int) {
	skipped = db.skippedWithoutSlot
	for _, key := range db.order {
		slot, present := db.slots[key]
		switch {
		case !present || slot.kind == slotConfigFiles:
		case slot.kind == slotSkipped || len(packages) >= maxPackages:
			skipped++
		default:
			packages = append(packages, slot.pkg)
		}
	}
	return packages, skipped
}

// readDpkgStatus reads the installed packages from the package database: the status file
// and its journal. skipped counts installed packages that could not be taken over; with
// any, the result is not the whole database and the status says so. When the journal
// cannot be read, nothing is reported (not the older state of the status file alone).
// dpkg takes the journal in by putting a new status file in place and then removing the
// entries; when that happened while it was read, it is read once more, and when it happens
// again, the database counts as unreadable: never an older or a mixed state as read.
func readDpkgStatus(files fsaccess.FS, root string) (packages []debPackage, status string, skipped int) {
	for attempt := 0; attempt < 2; attempt++ {
		packages, status, skipped, moved := readDpkgDatabase(files, root)
		if !moved {
			return packages, status, skipped
		}
	}
	return nil, StatusUnreadable, 0
}

// readDpkgDatabase reads the database once. moved: the status file or the journal changed
// while it was read.
//
// The status file seen before has to be the one that was read and the one seen after the
// journal: a status file from before dpkg took the journal in and a journal from after would
// miss the entries. A status file without a name (no link left) is one dpkg has replaced:
// where the file itself and not its directory is bound into a namespace, its path keeps
// leading to the replaced file, and reading again would not help.
func readDpkgDatabase(files fsaccess.FS, root string) (packages []debPackage, status string, skipped int, moved bool) {
	path := filepath.Join(root, dpkgStatusPath)
	before, err := files.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, StatusAbsent, 0, false
	}
	if err != nil {
		return nil, StatusUnreadable, 0, false
	}
	if replaced(before) {
		return nil, "", 0, true
	}
	file, err := files.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", 0, true
	}
	if err != nil {
		return nil, StatusUnreadable, 0, false
	}
	if opened, ok := file.(interface{ Stat() (fs.FileInfo, error) }); ok {
		info, err := opened.Stat()
		if err != nil || !sameFile(before, fsaccess.InfoOf(info)) || replaced(fsaccess.InfoOf(info)) {
			file.Close()
			return nil, "", 0, true
		}
	}
	db := newDpkgDatabase()
	counted := &countingReader{inner: io.LimitReader(file, maxDpkgBytes+1)}
	err = eachDpkgEntry(counted, db.fromStatus)
	file.Close()
	switch {
	case err != nil:
		return nil, StatusUnreadable, 0, false
	case counted.read > maxDpkgBytes || db.tooMany:
		return nil, StatusTooLarge, 0, false
	case db.twice:
		return nil, StatusInvalid, 0, false
	}

	journalStatus, moved := db.readJournal(files, root)
	if after, err := files.Stat(path); err != nil || !sameFile(before, after) || replaced(after) {
		moved = true
	}
	switch {
	case moved:
		return nil, "", 0, true
	case journalStatus != "":
		return nil, journalStatus, 0, false
	}
	packages, skipped = db.result()
	if skipped > 0 {
		return packages, StatusTruncated, skipped, false
	}
	return packages, StatusRead, 0, false
}

func sameFile(a, b fsaccess.Info) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.ModTime.Equal(b.ModTime)
}

// replaced: the file has no name left. Only said where the file system gave its numbers.
func replaced(info fsaccess.Info) bool { return info.Ino != 0 && info.Nlink == 0 }

// readJournal lays the entries of the journal over the database, in their order. status is
// empty when every entry was read, otherwise why the database counts as not read: an entry
// dpkg would not read (invalid), a journal beyond the bounds (too_large), a file that could
// not be read (unreadable). moved: an entry went away while it was read (dpkg took the
// journal in).
func (db *dpkgDatabase) readJournal(files fsaccess.FS, root string) (status string, moved bool) {
	dir := DpkgJournalDir(root)
	names, err := files.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false // no journal: the status file is the whole database
	}
	if err != nil {
		return StatusUnreadable, false
	}
	var entries []string
	for _, name := range names {
		if !IsDpkgJournalName(name) {
			continue
		}
		if len(name) > maxJournalNameDigits || len(entries) > 0 && len(name) != len(entries[0]) {
			return StatusInvalid, false
		}
		entries = append(entries, name)
	}
	if len(entries) > maxJournalEntries {
		return StatusTooLarge, false
	}
	sort.Strings(entries)
	total := 0
	for _, name := range entries {
		data, err := fsaccess.ReadLimited(files, filepath.Join(dir, name), maxJournalEntryBytes)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "", true
		case errors.Is(err, fsaccess.ErrTooLarge):
			return StatusTooLarge, false
		case err != nil:
			return StatusUnreadable, false
		}
		if total += len(data); total > maxJournalBytes {
			return StatusTooLarge, false
		}
		valid := true
		if err := eachDpkgEntry(bytes.NewReader(data), func(fields map[string]string) {
			valid = valid && db.fromJournal(fields)
		}); err != nil {
			return StatusUnreadable, false
		}
		if !valid {
			return StatusInvalid, false
		}
	}
	return "", false
}
