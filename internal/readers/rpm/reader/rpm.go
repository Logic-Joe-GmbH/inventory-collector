// Package reader selects the RPM database once per root. Every parser
// callback is provisional until the database and root have closed cleanly.
package reader

import (
	"bytes"
	"errors"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/bdb"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/header"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/sqlite"
)

const (
	sql = "rpmdb.sqlite"
	db  = "Packages"
	ndb = "Packages.db"
)

func locations() []string { return []string{"/var/lib/rpm/", "/usr/lib/sysimage/rpm/"} }

func Slot() contract.Spec {
	s := contract.Spec{
		Family: "rpm", Group: "packages", Kind: "package_database", Target: "packages:rpm",
		Read: read, Owned: owned, SideFiles: []string{"/etc/os-release", "/usr/lib/os-release"},
	}
	for _, base := range locations() {
		s.Files = append(s.Files, strings.TrimSuffix(base, "/"), base+sql, base+sql+"-wal", base+sql+"-journal", base+db, base+ndb)
	}
	return s
}

type source struct {
	path, kind string
	info       fsaccess.Info
	aliases    int
	sharedDir  bool
}

func same(a, b fsaccess.Info) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.ModTime.Equal(b.ModTime)
}

func stat(files contract.View, p string) (fsaccess.Info, error) {
	info, err := files.Stat(p)
	if err != nil {
		return fsaccess.Info{}, err
	}
	if !info.Mode.IsRegular() || info.IsDir || info.Ino == 0 || info.Nlink > 1 || info.Size < 0 {
		return fsaccess.Info{}, contract.ErrUnreadable
	}
	return info, nil
}

// File access treats a missing file after following a symlink as an unverified
// target. On Fedora the entire legacy directory is a link. Prove the
// alias first, then probe optional files only at the canonical location.
func sharedDirectory(files contract.View) (bool, error) {
	var dirs [2]fsaccess.Info
	for i, base := range locations() {
		info, err := files.Stat(strings.TrimSuffix(base, "/"))
		if errors.Is(err, contract.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if !info.IsDir || info.Ino == 0 {
			return false, contract.ErrUnreadable
		}
		dirs[i] = info
	}
	return dirs[0].Ino != 0 && dirs[0].Ino == dirs[1].Ino && dirs[0].Dev == dirs[1].Dev, nil
}

func selectSource(files contract.View) (source, error) {
	var s source
	shared, err := sharedDirectory(files)
	if err != nil {
		return source{}, err
	}
	for i, base := range locations() {
		if shared && i == 0 {
			continue
		}
		for _, kind := range []string{sql, db, ndb} {
			info, err := stat(files, base+kind)
			if errors.Is(err, contract.ErrNotExist) {
				continue
			}
			if err != nil {
				return source{}, err
			}
			if s.path == "" {
				s = source{path: base + kind, kind: kind, info: info}
			} else if s.info.Dev != info.Dev || s.info.Ino != info.Ino {
				return source{}, errConflict
			} else if s.kind != kind {
				// Ambiguous format, but only one proven file.
				return source{}, errAliasKind
			} else if !same(s.info, info) {
				if kind == db {
					return source{}, bdb.ErrChanged
				}
				return source{}, sqlite.ErrChanged
			}
			s.aliases |= 1 << i
		}
	}
	s.sharedDir = shared
	return s, nil
}

var errConflict = errors.New("rpm: conflicting databases")
var errAliasKind = errors.New("rpm: ambiguous database format")

// Repeat the selection as well as the metadata check: a second backend
// appearing mid-scan also invalidates a previously unambiguous choice.
func (s source) probe(files contract.View) (sqlite.State, error) {
	current, err := selectSource(files)
	if err != nil && err != errConflict && err != errAliasKind && err != sqlite.ErrChanged && err != bdb.ErrChanged {
		return sqlite.State{}, err
	}
	state := sqlite.State{Changed: err != nil || current.path != s.path ||
		current.aliases != s.aliases || current.sharedDir != s.sharedDir || !same(s.info, current.info)}
	if s.kind != sql {
		return state, nil
	}
	return s.sidecars(files, state)
}

func (s source) sidecars(files contract.View, state sqlite.State) (sqlite.State, error) {
	for i, base := range locations() {
		if (s.sharedDir && i == 0) || (s.aliases != 0 && s.aliases&(1<<i) == 0) {
			continue
		}
		for _, suffix := range []string{"-wal", "-journal"} {
			info, err := stat(files, base+sql+suffix)
			if errors.Is(err, contract.ErrNotExist) {
				continue
			}
			if err != nil {
				return sqlite.State{}, err
			}
			if suffix == "-wal" {
				state.WALBytes = max(state.WALBytes, info.Size)
			} else if info.Size > 0 {
				state.ActiveJournal = true
			}
		}
	}
	return state, nil
}

func (s source) visit(in contract.Input, f contract.File, yield func([]byte) bool) error {
	if !same(f.Info(), s.info) || !strings.HasSuffix(f.Resolved(), "/"+s.kind) {
		if s.kind == db {
			return bdb.ErrChanged
		}
		return sqlite.ErrChanged
	}
	probe := func() (sqlite.State, error) { return s.probe(in.Files) }
	if s.kind == sql {
		limits := sqlite.Limits{Bytes: sqlite.MaxFileSize + 200, Records: header.MaxRecords, Steps: 4_000_000, Active: in.Budget.Active}
		return sqlite.Read(f, s.info.Size, limits, probe, yield)
	}
	err := bdb.Read(f, s.info.Size, in.Budget.Active, yield)
	state, check := probe()
	if check != nil {
		return check
	}
	if state.Changed {
		return bdb.ErrChanged
	}
	return err
}

func failure(err error) contract.Result {
	switch err {
	case sqlite.ErrWAL, sqlite.ErrJournal, sqlite.ErrChanged:
		return contract.Result{Status: "stale", Reason: "wal_pending"}
	case bdb.ErrChanged:
		return contract.Result{Status: "stale"}
	case sqlite.ErrFileSize, bdb.ErrFileSize:
		return contract.Result{Status: "too_large", Skipped: 1}
	case sqlite.ErrUnsupported, bdb.ErrUnsupported:
		return contract.Result{Status: "unsupported"}
	case sqlite.ErrRecordSize, sqlite.ErrSchema, sqlite.ErrDepth, sqlite.ErrBytes,
		sqlite.ErrRecords, sqlite.ErrSteps, sqlite.ErrInactive, sqlite.ErrStopped,
		bdb.ErrRecordSize, bdb.ErrRecords, bdb.ErrBudget, bdb.ErrStopped, contract.ErrBudget,
		header.ErrBytes, header.ErrSteps, header.ErrRecords, header.ErrStopped:
		return contract.Result{Status: "truncated", Skipped: 1}
	case errConflict:
		return contract.Result{Status: "invalid", Reason: "conflicting_databases"}
	case errAliasKind, sqlite.ErrInvalid, sqlite.ErrNoPackages, sqlite.ErrShort, bdb.ErrInvalid, bdb.ErrShort:
		return contract.Result{Status: "invalid"}
	default: // Unverified state, read or close failure.
		return contract.Result{Status: "unreadable"}
	}
}

type scan struct {
	in     contract.Input
	left   header.Limits
	os     distribution
	seen   map[string]bool
	query  header.Questions
	found  map[string]bool
	result contract.Result
	cause  error
}

func (s *scan) row(blob []byte) bool {
	if !s.in.Budget.Active() {
		s.cause = contract.ErrBudget
		return false
	}
	var pkg header.Package
	err := header.Read(bytes.NewReader(blob), int64(len(blob)), &s.left, func(p header.Package) bool {
		pkg = p
		return true
	})
	switch err {
	case header.ErrPublicKey:
		return true
	case header.ErrBytes, header.ErrSteps, header.ErrRecords:
		s.cause = err
		return false
	case nil:
		if s.query != nil {
			s.cause = s.query.Owned(blob, s.found, s.in.Budget.Active)
			return s.cause == nil
		}
		c := component(pkg, s.os)
		if len(c.Purl) <= 2048 && !s.seen[c.Purl] {
			// Retained until the registry takes ownership, independently of
			// the temporary WithFile reservation.
			if !s.in.Budget.Reserve(int64(1536 + len(c.Purl) + len(pkg.Name) + len(pkg.EVR))) {
				s.cause = contract.ErrBudget
				return false
			}
			s.seen[c.Purl] = true
			s.result.Components = append(s.result.Components, c)
			return true
		}
	}
	// A malformed header, duplicate identity or overlong URL costs a row.
	s.result.Status = "truncated"
	s.result.Skipped++
	return s.query == nil
}

func (s *scan) run() contract.Result {
	in := s.in
	src, err := selectSource(in.Files)
	if err != nil {
		return failure(err)
	}
	switch src.kind {
	case "":
		// An orphaned live sidecar is not evidence that RPM disappeared.
		state, err := src.sidecars(in.Files, sqlite.State{})
		if err != nil {
			return failure(err)
		}
		if state.WALBytes > 0 || state.ActiveJournal {
			return failure(sqlite.ErrWAL)
		}
		return contract.Result{Status: "absent"}
	case ndb:
		return contract.Result{Status: "unsupported"}
	}
	if s.query == nil {
		s.os = release(in.Files)
	}
	s.left = header.Limits{Bytes: sqlite.MaxFileSize, Records: header.MaxRecords, Steps: 20_000_000}
	s.seen = make(map[string]bool)
	s.result.Status = "read"
	// Database and header buffers, page stack, index, visited sets and
	// optional ownership lookup. Read includes the metadata recheck.
	limits := contract.Limits{Read: sqlite.MaxFileSize + 512, Memory: 64 << 20}
	var parsed error
	err = in.Files.WithFile(src.path, limits, func(file contract.File) error {
		parsed = src.visit(in, file, s.row)
		return nil // Keep parser states distinct from access failures.
	})
	if errors.Is(err, contract.ErrNotExist) {
		return contract.Result{Status: "stale"}
	}
	if err != nil {
		return failure(err)
	}
	if (parsed == sqlite.ErrStopped || parsed == bdb.ErrStopped) && s.cause != nil {
		parsed = s.cause
	}
	if parsed != nil {
		result := failure(parsed)
		if result.Status == "truncated" {
			result.Skipped += s.result.Skipped
		}
		return result
	}
	if len(s.result.Components) > 0 {
		s.result.Owners = []contract.Ownership{{Device: src.info.Dev, Inode: src.info.Ino}}
	}
	return s.result
}

func read(in contract.Input) contract.Result {
	s := scan{in: in}
	return s.run()
}

func owned(in contract.Input, paths []string) ([]string, error) {
	if len(paths) > 10000 || !in.Budget.Reserve(int64(len(paths))*1024) {
		return nil, contract.ErrBudget
	}
	defer in.Budget.Release(int64(len(paths)) * 1024)
	s := scan{in: in, query: header.NewQuestions(paths), found: make(map[string]bool)}
	if result := s.run(); result.Status != "read" {
		return nil, contract.ErrUnreadable
	}
	var matches []string
	for _, p := range paths {
		if s.found[p] {
			matches = append(matches, p)
		}
	}
	return matches, nil
}
