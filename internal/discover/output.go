// Generation four is a closed local protocol. The sender only opens fixed
// names below the held directory. Paths and manifest bytes never cross it.
package discover

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/cms"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/mounts"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/observe"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/apk"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cmscommon"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/header"
)

const (
	listFile        = "applications.json"
	inventoryFile   = "inventory.json"
	observationFile = "observations.json"
	summaryFile     = "summary.txt"
	maxListBytes    = 1 << 20
)

var (
	invalid           = errors.New("invalid discovery generation")
	Stale             = errors.New("stale discovery generation")
	keyPattern        = regexp.MustCompile("^[0-9a-f]{16}$")
	instancePattern   = regexp.MustCompile("^[0-9a-f]{64}$")
	activationPattern = regexp.MustCompile("^[0-9a-f]{32}$")
	genPattern        = regexp.MustCompile("^gen-[0-9a-f]{16}$")
	ownerPattern      = regexp.MustCompile("^(system|user)$")
)

type Stamp struct {
	Generation string    `json:"generation"`
	Collected  time.Time `json:"collected_at"`
}
type reference struct {
	Bytes int    `json:"bytes"`
	SHA   string `json:"sha256"`
}

func ref(data []byte) reference { return reference{len(data), bom.Checksum(data)} }

type listEntry struct {
	Key      string               `json:"key"`
	Instance identity.InstanceKey `json:"instance_key"`
	Label    string               `json:"label"`
	Kind     []string             `json:"kind"`
	Origin   string               `json:"origin,omitempty"`
	Owner    string               `json:"owner,omitempty"`
	CMS      []string             `json:"cms,omitempty"`
	Direct   []string             `json:"direct,omitempty"`
	Binding  string               `json:"configured_source,omitempty"`
}
type list struct {
	Stamp
	KeyID          string      `json:"key_id,omitempty"`
	Version        int         `json:"version"`
	Collect        []string    `json:"collect"`
	ConfiguredOnly bool        `json:"configured_only,omitempty"`
	NoNames        bool        `json:"no_names"`
	NoLabels       bool        `json:"discovery_no_labels"`
	Inventory      reference   `json:"inventory"`
	Observations   reference   `json:"observations"`
	Applications   []listEntry `json:"applications"`
	Containers     string      `json:"containers"`
	Limited        bool        `json:"limited"`
	SkippedPersons int         `json:"skipped_persons"`
	SkippedHomes   int         `json:"skipped_homes"`
	CopyFailed     int         `json:"unreadable"`
	Reason         string      `json:"reason,omitempty"`
	ContentDirs    []string    `json:"cms_content_dirs,omitempty"`
	ContentDirsOf  string      `json:"cms_content_dirs_of"`
}
type inventory struct {
	Stamp
	Targets    []detect.Target  `json:"targets"`
	Components []bom.Component  `json:"components"`
	Source     *ContainerSource `json:"container_source,omitempty"`
	JSProof    string           `json:"js_proof,omitempty"`
	javaRuns   []javaRun
}

// ContainerSource is part of the hashed local inventory only. The outgoing
// target has the list generation but never an extra timestamp.
type ContainerSource struct {
	Generation string    `json:"generation"`
	Started    time.Time `json:"started_at"`
}

// Observations carries only series confirmed after closing the reader roots.
type Observations struct {
	Stamp
	Targets []detect.Target `json:"targets"`
	observe.Values
}
type Found struct {
	VerifiedCMS  map[string]detect.VerifiedSite
	VerifiedJS   map[string]detect.VerifiedLock
	source       *ContainerSource
	Started      time.Time // Earliest verified start, independent of observation completion.
	debTarget    *detect.Target
	debOffers    map[string][]bom.Property
	KeyID        string
	Applications []config.Application
	Document     *bom.Document
	Targets      []detect.Target
	Observations Observations
	Reason       string
	Activation   string
	SkippedHomes int
	// Limited: the discovery reached a bound and did not look at every place.
	Limited bool
	// Containers: absent, collected or not_collected (Docker found, no list).
	Containers string
	// Written: when the list was written; zero for an older list.
	Written time.Time
	// SkippedPersons: home directories of persons with lockfiles not looked into.
	SkippedPersons int
	// CopyFailed: lockfiles found but not copied; nothing of them is in the list.
	CopyFailed int
	// ListVersion: the version of the list; before 3 it says nothing about CMS.
	ListVersion int
	// ContentDirs and ContentDirsOf: what the discovery made of each entry of cms_content_dirs,
	// and the fingerprint of the entries it read (ContentDirsFingerprint).
	ContentDirs   []string
	ContentDirsOf string
}

// Unused gives the indexes and statuses of the entries of cms_content_dirs that had no effect,
// when the list was written for these entries; known is false for a list of other entries.
func (f Found) Unused(entries []config.ContentDir) (unused map[int]string, known bool) {
	if f.ListVersion < 3 || f.ContentDirsOf != ContentDirsFingerprint(entries) || len(f.ContentDirs) != len(entries) {
		return nil, len(entries) == 0
	}
	unused = map[int]string{}
	for index, status := range f.ContentDirs {
		if status != ContentDirUsed {
			unused[index] = status
		}
	}
	return unused, true
}

// contentDirStatuses: what the list may say of an entry of cms_content_dirs.
var contentDirStatuses = map[string]bool{
	ContentDirUsed: true, ContentDirNotFound: true, ContentDirNoInstallation: true, ContentDirAmbiguous: true, ContentDirCMSOff: true,
}

func writeFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// withoutPath is the reason of a failed copy without the path it names: the
// journal learns why, not where.
func withoutPath(err error) string {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err.Error()
	}
	return err.Error()
}

// Summary: the numbers of a discovery, one per line (`name=value`), for the
// installation script and the journal. No path, no content.
func Summary(result Result) string {
	byKind := map[string]int{}
	for _, app := range result.Applications {
		for _, kind := range app.Kind {
			byKind[kind]++
		}
	}
	var kinds []string
	for kind, count := range byKind {
		kinds = append(kinds, kind+":"+strconv.Itoa(count))
	}
	sort.Strings(kinds)
	var labels []string
	byCMS := map[string]int{}
	extensions, incomplete := 0, 0
	for _, app := range result.Applications {
		if !result.cmsOnly {
			labels = append(labels, app.Label)
		}
		for _, installation := range app.CMS {
			byCMS[installation.CMS]++
			extensions += len(installation.Extensions)
			if installation.Status != cms.StatusRead {
				incomplete++
			}
		}
	}
	unused := 0
	for _, status := range result.ContentDirs {
		if status != ContentDirUsed {
			unused++
		}
	}
	var installations []string
	for _, system := range []string{cms.WordPress, cms.Shopware} {
		if byCMS[system] > 0 {
			installations = append(installations, system+":"+strconv.Itoa(byCMS[system]))
		}
	}
	lines := []string{
		"applications=" + strconv.Itoa(len(labels)),
		"labels=" + strings.Join(labels, ","),
		"kinds=" + strings.Join(kinds, ","),
		"packages=" + strconv.Itoa(result.Packages),
		"runtimes=" + strings.Join(result.Runtimes, ","),
		"containers=" + result.Containers,
		"limited=" + strconv.FormatBool(result.Limited),
		"skipped_persons=" + strconv.Itoa(result.SkippedPersons),
		"copy_failed=" + strconv.Itoa(result.CopyFailed),
		"cms_installations=" + strings.Join(installations, ","),
		"cms_extensions=" + strconv.Itoa(extensions),
		"cms_incomplete=" + strconv.Itoa(incomplete),
		"cms_refused=" + strconv.Itoa(result.CMSRefused),
		"cms_content_dirs_unused=" + strconv.Itoa(unused),
	}
	return strings.Join(lines, "\n") + "\n"
}

type Store struct {
	Dir, Activation string
	UID, GID        uint32
	Now             time.Time
}

func pin(dir string) (fsaccess.PinnedDir, error) {
	if !filepath.IsAbs(dir) || dir != filepath.Clean(dir) {
		return nil, invalid
	}
	d, err := (fsaccess.OS{}).OpenDirNoFollow("/", dir)
	if err != nil {
		return nil, invalid
	}
	return d.(fsaccess.PinnedDir), nil
}
func (s Store) matches(st fsaccess.Info, mode fs.FileMode) bool {
	return st.Mode == mode && st.UID == s.UID && st.GID == s.GID && (st.IsDir || st.Nlink == 1)
}
func (s Store) open() (fsaccess.PinnedDir, error) {
	d, err := pin(s.Dir)
	if err != nil {
		return nil, invalid
	}
	st, err := d.Info()
	salt, e := d.Metadata("salt")
	if err != nil || e != nil || !s.matches(st, fs.ModeDir|0750) || salt.UID != s.UID || salt.Mode != 0600 || salt.Nlink != 1 || salt.Size != 32 {
		d.Close()
		return nil, invalid
	}
	return d, nil
}
func (s Store) read(d fsaccess.PinnedDir, name string, mode fs.FileMode, limit int) ([]byte, error) {
	info, err := d.Metadata(name)
	if err != nil || !s.matches(info, mode) || info.Size < 1 || info.Size > int64(limit) {
		return nil, invalid
	}
	f, st, err := d.OpenAt(name)
	if err != nil {
		return nil, invalid
	}
	if !s.matches(st, mode) || st.Dev != info.Dev || st.Ino != info.Ino || st.Size != info.Size {
		f.Close()
		return nil, invalid
	}
	data, err := io.ReadAll(io.LimitReader(f, st.Size+1))
	if f.Close() != nil || err != nil || int64(len(data)) != st.Size {
		return nil, invalid
	}
	return data, nil
}

// Installed reads the root-owned migration gate. Unknown is never "absent".
func Installed(dir, admin string, owner uint32, now time.Time) (Store, error) {
	d, err := pin(admin)
	if err != nil {
		return Store{}, invalid
	}
	defer d.Close()
	st, err := d.Info()
	if err != nil || st.Mode != fs.ModeDir|0755 || st.UID != owner {
		return Store{}, invalid
	}
	if _, err := d.Metadata("discovery-migration.pending"); !errors.Is(err, fs.ErrNotExist) {
		return Store{}, invalid
	}
	a := Store{UID: owner, GID: st.GID}
	uid, err := a.read(d, "discovery.uid", 0644, 16)
	n, e := strconv.ParseUint(strings.TrimSuffix(string(uid), "\n"), 10, 32)
	if err != nil || e != nil || n == 0 {
		return Store{}, invalid
	}
	start, err := a.read(d, "discovery.start", 0644, 128)
	activation, ok := strings.CutSuffix(string(start), " ok\n")
	if err != nil || !ok || !activationPattern.MatchString(activation) {
		return Store{}, invalid
	}
	out, err := pin(dir)
	if err != nil {
		return Store{}, invalid
	}
	info, err := out.Info()
	if out.Close() != nil || err != nil || info.UID != uint32(n) {
		return Store{}, invalid
	}
	return Store{dir, activation, uint32(n), info.GID, now.UTC()}, nil
}
func (s Store) Salt() ([]byte, error) {
	d, err := s.open()
	if err != nil {
		return nil, err
	}
	defer d.Close()
	salt, err := s.read(d, "salt", 0600, 32)
	if err != nil || len(salt) != 32 || bytes.Equal(salt, make([]byte, 32)) {
		return nil, invalid
	}
	return salt, nil
}
func fresh() string {
	var id [8]byte
	rand.Read(id[:])
	return "gen-" + hex.EncodeToString(id[:])
}
func (s Store) replace(name string, data []byte) error {
	p := filepath.Join(s.Dir, name)
	if err := os.Remove(p + ".new"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return invalid
	}
	if writeFile(p+".new", data) != nil || os.Rename(p+".new", p) != nil {
		return invalid
	}
	return nil
}

// An independent start record survives a killed search. Publication of the
// pointer alone cannot make an earlier attempt eligible again.
type Attempt struct {
	Activation string
	Generation string
	Second     bool
	Started    time.Time `json:"started_at"`
}
type retryMarker struct {
	Attempt
	Used readers.Usage
}

func (s Store) attempt(d fsaccess.PinnedDir) (Attempt, error) {
	var a Attempt
	data, err := s.read(d, "attempt", 0640, 256)
	if err != nil || !strict(data, &a) || a.Activation != s.Activation || !genPattern.MatchString(a.Generation) ||
		a.Started.IsZero() || a.Started.Location() != time.UTC {
		return Attempt{}, invalid
	}
	return a, nil
}
func (s Store) Begin(second bool, b *readers.Budget) (Attempt, *readers.Budget, error) {
	d, err := s.open()
	if err != nil {
		return Attempt{}, nil, invalid
	}
	defer d.Close()
	started := s.Now.UTC()
	if second {
		first, err := s.attempt(d)
		if err != nil || first.Second {
			return Attempt{}, nil, nil
		}
		// An actual retry shares the reader budget and its time reference.
		// Neither it nor a second self-check starts a new measurement.
		started = first.Started
		if done, e := s.read(d, "complete", 0640, 256); e == nil {
			var completed Attempt
			if strict(done, &completed) && completed == first {
				return Attempt{}, nil, nil
			}
		}
		if _, err := d.Metadata("retry"); errors.Is(err, fs.ErrNotExist) {
			return Attempt{}, nil, s.complete(first)
		}
		data, err := s.read(d, "retry", 0640, 2048)
		var m retryMarker
		if err != nil || !strict(data, &m) || m.Attempt != first {
			return Attempt{}, nil, nil
		}
		b, err = readers.Resume(m.Used)
		if err != nil {
			return Attempt{}, nil, invalid
		}
		if !b.Active() {
			return Attempt{}, nil, s.complete(first)
		}
		if os.Rename(filepath.Join(s.Dir, "retry"), filepath.Join(s.Dir, "consumed")) != nil {
			return Attempt{}, nil, invalid
		}
	}
	if !second {
		if err := os.Remove(filepath.Join(s.Dir, "retry")); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return Attempt{}, nil, invalid
		}
	}
	a := Attempt{Activation: s.Activation, Generation: fresh(), Second: second, Started: started}
	data, _ := json.Marshal(a)
	if s.replace("attempt", data) != nil {
		return Attempt{}, nil, invalid
	}
	return a, b, nil
}

// A failed second self-check must invalidate even an otherwise complete
// first view. Only the matching final invocation authorizes a read.
func (s Store) complete(a Attempt) error {
	data, _ := json.Marshal(a)
	return s.replace("complete", data)
}
func (a Attempt) measurement(end time.Time, targets []detect.Target, source *ContainerSource) (time.Time, error) {
	if a.Started.IsZero() || a.Started.After(end) || end.Sub(a.Started) > 15*time.Minute {
		return time.Time{}, invalid
	}
	for _, t := range targets {
		if t.ID != "containers" || t.Generation == "" {
			continue
		}
		if source == nil || source.Generation != t.Generation || source.Started.IsZero() ||
			source.Started.Location() != time.UTC || source.Started.After(end) || a.Started.Sub(source.Started) > 10*time.Minute {
			return time.Time{}, invalid
		}
		if source.Started.Before(a.Started) {
			return source.Started, nil
		}
		return a.Started, nil
	}
	if source != nil {
		return time.Time{}, invalid
	}
	return a.Started, nil
}

func (s Store) publish(a Attempt, l list, inv inventory, obs Observations, result Result, b *readers.Budget) error {
	if _, err := a.measurement(l.Collected, inv.Targets, inv.Source); err != nil || l.Generation != a.Generation {
		return invalid
	}
	d, err := s.open()
	if err != nil {
		return invalid
	}
	defer d.Close()
	cur, err := s.attempt(d)
	if err != nil || cur != a {
		return invalid
	}
	ib, e1 := json.Marshal(inv)
	ob, e2 := json.Marshal(obs)
	l.Inventory, l.Observations = ref(ib), ref(ob)
	lb, e3 := json.Marshal(l)
	if e1 != nil || e2 != nil || e3 != nil || len(lb) > maxListBytes || len(ob) > maxListBytes || len(ib) > readers.MaxInventory {
		return invalid
	}
	path := filepath.Join(s.Dir, a.Generation)
	if os.Mkdir(path, 0750) != nil {
		return invalid
	}
	for name, data := range map[string][]byte{listFile: lb, inventoryFile: ib, observationFile: ob, summaryFile: []byte(Summary(result))} {
		if writeFile(filepath.Join(path, name), data) != nil {
			return invalid
		}
	}
	if result.Retry && !a.Second && b.Active() {
		marker, err := json.Marshal(retryMarker{a, b.Usage()})
		if err != nil || s.replace("retry", marker) != nil {
			return invalid
		}
	}
	old, _ := d.Pointer()
	tmp := filepath.Join(s.Dir, "current.new")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return invalid
	}
	if os.Symlink(a.Generation, tmp) != nil || os.Rename(tmp, filepath.Join(s.Dir, "current")) != nil {
		return invalid
	}
	// Only fixed children of old, recognized generations. Never recurse
	// through a path provided by a report.
	names, _, err := d.Names(1024)
	if err == nil {
		for _, name := range names {
			if !genPattern.MatchString(name) || name == old || name == a.Generation {
				continue
			}
			info, err := d.Metadata(name)
			if err != nil || !s.matches(info, fs.ModeDir|0750) {
				continue
			}
			for _, file := range []string{listFile, inventoryFile, observationFile, summaryFile} {
				os.Remove(filepath.Join(s.Dir, name, file))
			}
			os.Remove(filepath.Join(s.Dir, name))
		}
	}
	if a.Second || result.Reason == CheckFailed || result.Reason == Writable {
		return s.complete(a)
	}
	return nil
}

// Canonical bytes rule out unknown, duplicated, case-folded and missing
// fields as well as alternative encodings, trailing data and invalid UTF-8.
// Bound nesting and allocations before decoding recursive BOM components.
func strict(data []byte, out any) bool {
	depth, objects := 0, 0
	quoted, escape := false, false
	for _, c := range data {
		if quoted {
			if escape {
				escape = false
			} else if c == '\\' {
				escape = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			objects++
			if depth > 36 || objects > 200000 {
				return false
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	if depth != 0 || json.Unmarshal(data, out) != nil {
		return false
	}
	canonical, err := json.Marshal(out)
	return err == nil && bytes.Equal(data, canonical)
}

func (s Store) Load(cfg *config.Config) (Found, error) {
	return s.loadUsing(cfg, s.decode)
}

func (s Store) loadUsing(cfg *config.Config, decode func(*config.Config, string, []byte, []byte, []byte) (Found, error)) (Found, error) {
	d, err := s.open()
	if err != nil {
		return Found{}, invalid
	}
	defer d.Close()
	a, err := s.attempt(d)
	if err != nil {
		return Found{}, invalid
	}
	done, err := s.read(d, "complete", 0640, 256)
	var final Attempt
	if err != nil || !strict(done, &final) || final != a {
		return Found{}, invalid
	}
	ptr, err := d.Metadata("current")
	if err != nil || ptr.Mode&fs.ModeSymlink == 0 || ptr.UID != s.UID || ptr.GID != s.GID || ptr.Nlink != 1 {
		return Found{}, invalid
	}
	name, err := d.Pointer()
	if err != nil || name != a.Generation {
		return Found{}, invalid
	}
	g, err := d.Subdir(name)
	if err != nil {
		return Found{}, invalid
	}
	defer g.Close()
	st, err := g.Info()
	if err != nil || !s.matches(st, fs.ModeDir|0750) {
		return Found{}, invalid
	}
	lb, e1 := s.read(g, listFile, 0640, maxListBytes)
	ib, e2 := s.read(g, inventoryFile, 0640, readers.MaxInventory)
	ob, e3 := s.read(g, observationFile, 0640, maxListBytes)
	if e1 != nil || e2 != nil || e3 != nil {
		return Found{}, invalid
	}
	f, err := decode(cfg, name, lb, ib, ob)
	last, e := s.attempt(d)
	if err != nil {
		return Found{}, err
	}
	if e != nil || last != a {
		return Found{}, invalid
	}
	f.Started, err = a.measurement(f.Written, f.Targets, f.source)
	if err != nil {
		return Found{}, err
	}
	f.Activation = s.Activation
	return f, nil
}

func hasJS(targets []detect.Target) bool {
	return slices.ContainsFunc(targets, func(t detect.Target) bool {
		return t.Kind == detect.KindLockfile && (strings.HasSuffix(t.ID, ":npm") || strings.HasSuffix(t.ID, ":pnpm"))
	})
}

// A configured CMS can be projected onto an explicit service even if
// no JS lock is present. Bind it using the same local manifest proof.
func needsSourceProof(l list, inv inventory) bool {
	return hasJS(inv.Targets) || slices.ContainsFunc(l.Applications, func(a listEntry) bool {
		return a.Binding != "" && len(a.CMS) > 0
	})
}

// Bind the source and application roles to the hashed inventory, including
// the order of the headers. No file names or service names are needed here.
func jsProof(l list) string {
	fields := []string{l.Generation, l.KeyID}
	for _, app := range l.Applications {
		fields = append(fields, app.Key, string(app.Instance), app.Binding)
		// Old generations used graph paths as pnpm instance keys.
		if slices.Contains(app.Kind, "pnpm") {
			fields = append(fields, "pnpm-importers-v1")
		}
	}
	data, _ := json.Marshal(fields)
	return bom.Checksum(data)
}

func (s Store) decode(cfg *config.Config, name string, lb, ib, ob []byte) (Found, error) {
	if !genPattern.MatchString(name) || len(lb) > maxListBytes || len(ob) > maxListBytes || len(ib) > readers.MaxInventory {
		return Found{}, invalid
	}
	var l list
	var inv inventory
	var obs Observations
	if !strict(lb, &l) || l.Version != 4 || l.Generation != name || l.Inventory != ref(ib) || l.Observations != ref(ob) || !strict(ib, &inv) || !strict(ob, &obs) || inv.Stamp != l.Stamp || obs.Stamp != l.Stamp {
		return Found{}, invalid
	}
	if l.Collected.IsZero() || l.Collected.Location() != time.UTC || l.Collected.After(s.Now) {
		return Found{}, invalid
	}
	if s.Now.Sub(l.Collected) > 15*time.Minute {
		return Found{}, Stale
	}
	// The sender cannot recreate the keys. Require the hashed inventory
	// and its manifest to attest the same source, even with open names.
	if needsSourceProof(l, inv) {
		if !digestKey(l.KeyID) || inv.JSProof != jsProof(l) {
			return Found{}, invalid
		}
	} else if inv.JSProof != "" {
		return Found{}, invalid
	}
	return validate(cfg, l, inv, obs)
}

// The legacy parsers only see handles opened on the verified application.
// Their fixed host probes hit an empty view. CMS data stays in memory.
type applicationFS struct {
	dir    fsaccess.Dir
	files  map[string]FileID
	cms    []byte
	failed string
}

func (v *applicationFS) Stat(string) (fsaccess.Info, error) { return fsaccess.Info{}, fs.ErrNotExist }
func (v *applicationFS) ReadDir(string) ([]string, error)   { return nil, fs.ErrNotExist }
func (v *applicationFS) Open(p string) (io.ReadCloser, error) {
	if p == "/cms" {
		return io.NopCloser(bytes.NewReader(v.cms)), nil
	}
	id, ok := v.files[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	file, st, err := v.dir.OpenAt(filepath.Base(p))
	if err != nil || st.Dev != id.Dev || st.Ino != id.Ino || st.Nlink != 1 || st.Size != id.Size {
		if file != nil {
			file.Close()
		}
		v.failed = filepath.Base(p)
		return nil, fsaccess.ErrChanged
	}
	return file, nil
}

func evaluate(files *fsaccess.Discovery, app Application, cfg *config.Config, host bool, names *identity.Policy) (listEntry, bom.Component, []detect.Target, string) {
	var empty bom.Component
	e := listEntry{Key: app.Key, Instance: app.Instance, Label: app.Label, Kind: app.Kind, Origin: app.Origin, Owner: app.Owner}
	dir, err := files.OpenDirNoFollow(app.DirRoot, app.Dir)
	if err != nil {
		return e, empty, nil, "directory"
	}
	st, err := dir.Info()
	if err != nil || st.Dev != app.DirID.Dev || st.Ino != app.DirID.Ino {
		dir.Close()
		return e, empty, nil, "directory"
	}
	v := &applicationFS{dir: dir, files: map[string]FileID{}}
	c := config.Application{Service: e.Key, Key: e.Key, Label: e.Label, Discovered: true, Origin: e.Origin, Owner: e.Owner, Path: "/app", CMSAware: true}
	var extra []detect.Target
	for _, kind := range e.Kind {
		name := app.Lockfiles[kind]
		if !host || config.LockfileNames[kind] != name {
			extra = append(extra, detect.Target{ID: "lockfile:" + e.Key + ":" + kind, Kind: detect.KindLockfile, RefPrefix: "app:" + e.Key + "/" + kind + "/", Status: detect.StatusNotCollected})
			continue
		}
		c.Kind = append(c.Kind, kind)
		v.files["/app/"+name] = app.Files[kind]
	}
	if len(app.CMS) > 0 {
		v.cms, _ = json.Marshal(cms.File{Version: cms.FileVersion, Installations: app.CMS})
		c.CMSFile = "/cms"
		for _, installation := range app.CMS {
			c.CMS = append(c.CMS, installation.CMS)
		}
		sort.Strings(c.CMS)
	}
	var options detect.Options
	if names != nil {
		options.JSInstance = func(kind, place string) (string, error) {
			return jsInstance(names, identity.Host, app.Dir, kind, place)
		}
	}
	doc, targets := detect.Collect(context.Background(), &config.Config{Applications: []config.Application{c}, DiscoveryCMSOff: !cfg.Enabled("cms")}, v, options)
	if dir.Close() != nil || len(doc.Components) != 1 {
		return e, empty, nil, "directory"
	}
	if v.failed != "" {
		return e, empty, nil, kindOf[v.failed]
	}
	for _, target := range targets {
		if target.Kind == detect.KindLockfile || target.Kind == detect.KindCMSExtensions {
			if target.Kind == detect.KindCMSExtensions {
				e.CMS = append(e.CMS, strings.Split(target.ID, ":")[2])
			}
			extra = append(extra, target)
		}
	}
	if len(doc.Dependencies) > 0 {
		e.Direct = doc.Dependencies[0].DependsOn
	}
	if app.Marker != "" && len(e.CMS) == 0 {
		e.CMS = []string{app.Marker}
		extra = append(extra, detect.Target{ID: "cms:" + e.Key + ":" + app.Marker, Kind: detect.KindCMSExtensions, Status: "not_collected", RefPrefix: "app:" + e.Key + "/cms/" + app.Marker + "/"})
	}
	return e, doc.Components[0], extra, ""
}

func assemble(files *fsaccess.Discovery, result *Result, cfg *config.Config, stamp Stamp) (list, inventory, Observations) {
	return assembleAt(files, result, cfg, stamp, true)
}
func assembleAt(files *fsaccess.Discovery, result *Result, cfg *config.Config, stamp Stamp, host bool) (list, inventory, Observations) {
	return assembleSources(files, result, cfg, stamp, host, nil, nil)
}

func assembleSources(files *fsaccess.Discovery, result *Result, cfg *config.Config, stamp Stamp, host bool, names *identity.Policy, bindings map[string]string) (list, inventory, Observations) {
	l := list{Stamp: stamp, Version: 4, Collect: cfg.EffectiveCollect(), ConfiguredOnly: cfg.ConfiguredOnly(),
		NoNames: cfg.NoNames, NoLabels: cfg.DiscoveryNoLabels, Containers: result.Containers,
		Limited: result.Limited, SkippedPersons: result.SkippedPersons, SkippedHomes: result.SkippedHomes, ContentDirs: result.ContentDirs, ContentDirsOf: result.ContentDirsOf, Reason: result.Reason, Applications: []listEntry{}}
	inv := inventory{Stamp: stamp, Targets: []detect.Target{}, Components: []bom.Component{}}
	obs := Observations{Stamp: stamp, Targets: []detect.Target{}}
	for _, kind := range []string{"processes", "resources", "ports"} {
		obs.Targets = append(obs.Targets, detect.Target{ID: kind, Kind: kind, Status: detect.StatusNotCollected})
	}
	kept := result.Applications[:0]
	for _, app := range result.Applications {
		e, c, ts, failed := evaluate(files, app, cfg, host, names)
		e.Binding = bindings[app.Key]
		if failed != "" {
			result.CopyFailed++
			result.CopyErrors = append(result.CopyErrors, failed+" of "+app.Label+": not the file that was found")
			continue
		}
		kept = append(kept, app)
		l.Applications = append(l.Applications, e)
		inv.Components = append(inv.Components, c)
		inv.Targets = append(inv.Targets, ts...)
	}
	result.Applications = kept
	l.CopyFailed = result.CopyFailed
	return l, inv, obs
}

func jsInstance(names *identity.Policy, slot identity.SlotKey, dir, kind, place string) (string, error) {
	valid := oldInstance.MatchString(place)
	if kind == "pnpm" {
		project, link, nested := strings.Cut(place, ">")
		valid = !nested && jsLink.MatchString(place) || nested && jsLink.MatchString(link) && jsProject.MatchString(project)
	}
	if names == nil || kind != "npm" && kind != "pnpm" || !valid {
		return "", invalid
	}
	key, err := names.Instance(kind, slot, dir, place)
	return string(key), err
}

// Keep the service assignment key independent of the installation. JS
// children have already been keyed before assembling the direct edges.
func instancesForSelection(names *identity.Policy, apps []Application, inv *inventory) error {
	return instancesAt(names, identity.Host, apps, inv)
}
func instancesAt(names *identity.Policy, slot identity.SlotKey, apps []Application, inv *inventory) error {
	for i, app := range apps {
		c := &inv.Components[i]
		if names.NoNames() && len(app.CMS) > 0 {
			if err := protectCMS(names, slot, app.Key, c.Components); err != nil {
				return err
			}
		}
		c.Properties = append(c.Properties, bom.Property{Name: detect.PropInstanceKey, Value: string(app.Instance)})
	}
	return nil
}

func pack(inv *inventory, applications []listEntry) error {
	direct := map[string]bool{}
	for _, a := range applications {
		for _, id := range a.Direct {
			direct[id] = true
		}
	}
	base := *inv
	base.Components = []bom.Component{}
	raw, _ := json.Marshal(base)
	envelope := len(raw) + len(inv.Targets)*48
	mandatory := envelope
	targets := make([]readers.Target, len(inv.Targets))
	index := map[string]int{}
	for i, t := range inv.Targets {
		index[t.RefPrefix] = i
		targets[i].Kind = t.Kind
		targets[i].Slot = identity.Host
		targets[i].Status = t.Status
		targets[i].Skipped = t.Skipped
		if rest, ok := strings.CutPrefix(t.ID, "container:"); ok {
			key, _, _ := strings.Cut(rest, "/")
			targets[i].Slot = identity.SlotKey(key)
		}
	}
	var parts []readers.Part
	for _, c := range inv.Components {
		if !strings.HasPrefix(c.BOMRef, "app:") {
			idx, ok := index[targetPrefix(c.BOMRef)]
			if !ok {
				return invalid
			}
			detail := readers.Required
			if targets[idx].Slot != identity.Host {
				detail = readers.ContainerContent
			} else if inv.Targets[idx].Kind == "java_archives" || inv.Targets[idx].Kind == "programs" || inv.Targets[idx].Kind == "go_binaries" {
				detail = readers.ArchiveOrProgram
			}
			raw, _ := json.Marshal(c)
			parts = append(parts, readers.Part{Target: idx, Bytes: len(raw) + 1, Count: bom.Count([]bom.Component{c}), Detail: detail})
			continue
		}
		kids := c.Components
		c.Components = nil
		header, _ := json.Marshal(c)
		mandatory += len(header) + 20
		for _, kid := range kids {
			p := strings.SplitN(kid.BOMRef, "/", 3)
			if len(p) < 3 {
				return invalid
			}
			prefix := p[0] + "/" + p[1] + "/"
			if p[1] == "cms" {
				prefix += strings.SplitN(p[2], "/", 2)[0] + "/"
			}
			idx, ok := index[prefix]
			if !ok {
				return invalid
			}
			raw, _ := json.Marshal(kid)
			detail := readers.Transitive
			if p[1] == "cms" || direct[kid.BOMRef] {
				detail = readers.Required
			}
			parts = append(parts, readers.Part{Target: idx, Bytes: len(raw) + 1, Count: bom.Count([]bom.Component{kid}), Detail: detail})
		}
	}
	keep, err := readers.Fit(mandatory, targets, parts)
	if err != nil {
		return invalid
	}
	n := 0
	retained := inv.Components[:0]
	for i := range inv.Components {
		c := &inv.Components[i]
		if !strings.HasPrefix(c.BOMRef, "app:") {
			if keep[n] {
				retained = append(retained, *c)
			}
			n++
			continue
		}
		kids := c.Components[:0]
		for _, kid := range c.Components {
			if keep[n] {
				kids = append(kids, kid)
			}
			n++
		}
		c.Components = kids
		retained = append(retained, *c)
	}
	inv.Components = retained
	lost := map[identity.SlotKey]int{}
	for i, t := range targets {
		if t.Slot != identity.Host && t.Skipped > inv.Targets[i].Skipped {
			lost[t.Slot] += t.Skipped - inv.Targets[i].Skipped
		}
		inv.Targets[i].Status = t.Status
		inv.Targets[i].Skipped = t.Skipped
	}
	for i, t := range targets {
		if count := lost[t.Slot]; count > 0 {
			if t.Kind == "container_slot" {
				inv.Targets[i].Status = "truncated"
				inv.Targets[i].Skipped += count
			} else if t.Status == "read" {
				inv.Targets[i].Status = "partial"
			}
		}
	}
	if len(inv.javaRuns) > 0 && !slices.Contains(keep, false) {
		remaining := readers.MaxInventory - (mandatory - envelope)
		for _, part := range parts {
			remaining -= part.Bytes
		}
		inv.scopeJava(remaining)
	}
	inv.javaRuns = nil
	return nil
}

func targetOK(t detect.Target) bool {
	if !validSources(t) {
		return false
	}
	if t.Kind != "container_list" && (t.Generation != "" || t.Count != nil || t.Slots != nil || t.Unassigned != nil || t.Runtime != "") {
		return false
	}
	if t.Ref != "" || t.OriginIndexes != "" || t.PackageStates != "" || t.Skipped < 0 || t.Skipped > cms.MaxSkipped || len(t.Reasons) > cms.MaxReasons {
		return false
	}
	switch t.Status {
	case "read", "absent", "unreadable", "partial", "invalid", "stale", "unsupported", "too_large", "not_collected", "truncated":
	default:
		return false
	}
	if t.Status == "read" && (len(t.Reasons) > 0 || t.Skipped != 0) {
		return false
	}
	for i, r := range t.Reasons {
		if slices.Contains(t.Reasons[:i], r) {
			return false
		}
		switch r {
		case "conflicting_databases":
			if t.Kind != detect.KindPackageDatabase || t.Status != "invalid" || len(t.Reasons) != 1 {
				return false
			}
			if t.ID == "packages:rpm" {
				if t.RefPrefix != databasePrefix(t.ID) {
					return false
				}
			} else {
				parent, local, _ := strings.Cut(t.ID, "/")
				key, ok := strings.CutPrefix(parent, "container:")
				if !ok || !digestKey(key) || local != "packages:rpm" || t.RefPrefix != t.ID+"/" {
					return false
				}
			}
		case "identity_unknown", "budget_exhausted", "mount_skipped", "wrong_root", "empty_root", "list_changed", "no_container_list", "rootless_unsupported", "wal_pending", cms.ReasonLinkOutside, cms.ReasonNoContentDir, cms.ReasonTwoContentDirs, cms.ReasonCoreUnreadable, cms.ReasonCoreNotFound, cms.ReasonPlaceUnreadable, cms.ReasonContentShared, cms.ReasonBudgetSpent:
		default:
			return false
		}
	}
	return true
}
func properties(c bom.Component) (map[string]string, bool) {
	if c.Group != "" || c.CPE != "" || len(c.Hashes) != 0 || len(c.Properties) > 16 {
		return nil, false
	}
	m := map[string]string{}
	for _, p := range c.Properties {
		if _, ok := m[p.Name]; ok || len(p.Value) > 1024 {
			return nil, false
		}
		m[p.Name] = p.Value
	}
	return m, true
}

var pkgToken = regexp.MustCompile(`^(@[A-Za-z0-9._-]+/)?[A-Za-z0-9_][A-Za-z0-9._-]*$`)
var release = regexp.MustCompile(`^[A-Za-z0-9._+~-]{0,128}$`)
var jsLink = regexp.MustCompile(`^(@?[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+$`)
var jsProject = regexp.MustCompile(`^@?[A-Za-z0-9_.-]+(/@?[A-Za-z0-9_.-]+)*$`)
var oldInstance = regexp.MustCompile(`^(@?[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+(>(@?[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+)*$`)
var pluginClass = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_\\]*$`)

func validChild(c bom.Component, kind, prefix string, refs map[string]bool, modern, hidden bool) bool {
	props, ok := properties(c)
	if !ok || refs[c.BOMRef] || len(c.Name) > 255 || c.Scope != "" && c.Scope != "excluded" {
		return false
	}
	refs[c.BOMRef] = true
	if extraCMS.MatchString(kind) {
		version := cmscommon.Version(c.Version)
		if c.Type == "library" {
			version = cmscommon.ExtensionVersion(kind, c.Version)
		}
		if c.Purl != "" || c.Scope != "" || props[detect.PropCMS] != kind || c.Version != version {
			return false
		}
		if c.Type == "application" {
			if c.Name != kind || c.BOMRef != strings.TrimSuffix(prefix, "/") || props[detect.PropCMSRole] != "core" || len(props) != 2 {
				return false
			}
			for _, kid := range c.Components {
				if kid.Type != "library" || !validChild(kid, kind, prefix, refs, modern, hidden) {
					return false
				}
			}
			return true
		}
		place := props[detect.PropExtensionPlace]
		subtype := "plugin"
		if place == "themes" {
			subtype = "theme"
		} else if place != "plugins" && place != "custom-plugins" {
			return false
		}
		return c.Type == "library" && len(c.Components) == 0 && len(props) == 5 && validExtensionName(kind, c.Name, hidden) && props[detect.PropExtensionKind] == subtype && props[detect.PropExtensionKey] == c.Name && props[detect.PropExtensionHeader] == "true" && c.BOMRef == prefix+place+"/"+c.Name
	}
	if kind == "wordpress" || kind == "shopware" {
		if c.Purl != "" || c.Scope != "" || props[detect.PropCMS] != kind {
			return false
		}
		if c.Type == "application" {
			if kind != "wordpress" || c.Name != kind || c.BOMRef != strings.TrimSuffix(prefix, "/") || props[detect.PropCMSRole] != "core" || len(props) != 2 || c.Version != "" && !cms.IsVersion(c.Version) {
				return false
			}
			for _, kid := range c.Components {
				if kid.Type != "library" || !validChild(kid, kind, prefix, refs, modern, hidden) {
					return false
				}
			}
			return true
		}
		for k, value := range props {
			if hidden && (k == detect.PropComposerName || value == "") {
				return false
			}
			switch k {
			case detect.PropCMS, detect.PropExtensionKind, detect.PropExtensionKey, detect.PropExtensionPlace, detect.PropExtensionHeader, detect.PropExtensionForm, detect.PropUpdateURI, detect.PropComposerName:
			default:
				return false
			}
		}
		ext := cms.Extension{Name: c.Name, Version: c.Version, Kind: props[detect.PropExtensionKind], Place: props[detect.PropExtensionPlace], Form: props[detect.PropExtensionForm], UpdateURI: props[detect.PropUpdateURI], ComposerName: props[detect.PropComposerName]}
		if hidden {
			ext.Name, ok = privateExtensionName(c.Name, ext.Form)
			if !ok || ext.Form == cms.FormFile && ext.Place == cms.PlacePlugins && props[detect.PropExtensionHeader] != "true" {
				return false
			}
		}
		b, _ := json.Marshal(cms.File{Version: cms.FileVersion, Installations: []cms.Installation{{CMS: kind, Status: "read", Extensions: []cms.Extension{ext}}}})
		_, err := cms.Decode(b)
		return err == nil && len(c.Components) == 0 && c.Type == "library" && props[detect.PropExtensionKey] == c.Name && (props[detect.PropExtensionHeader] == "true" || props[detect.PropExtensionHeader] == "false") && c.BOMRef == prefix+ext.Place+"/"+c.Name
	}
	if c.Type != "library" || len(c.Components) > 0 {
		return false
	}
	if instance := props[detect.PropInstanceKey]; digestKey(instance) && strings.HasPrefix(c.BOMRef, prefix+instance+"/") {
		if bundle, ok := props[detect.PropComposerType]; ok {
			if hidden || kind != "composer" || bundle != "ibexa-bundle" && bundle != "ezplatform-bundle" {
				return false
			}
			delete(props, detect.PropComposerType)
		}
		if v, ok := props[detect.PropUnresolvedVersion]; ok {
			if c.Version != "" || !packageVersion(ecosystem(kind), v, hidden) {
				return false
			}
			delete(props, detect.PropUnresolvedVersion)
		}
		if c.Scope == "excluded" {
			marker := ""
			switch ecosystem(kind) {
			case "npm":
				marker = "cdx:npm:package:development"
			case "composer":
				marker = "cdx:composer:package:isDevRequirement"
			}
			if marker != "" && props[marker] == "true" {
				delete(props, marker)
			}
		}
		return len(props) == 1 && validPackage(c, kind, strings.TrimPrefix(c.BOMRef, prefix+instance+"/"), hidden)
	}
	if hidden || len(c.Version) > 64 || !release.MatchString(c.Version) || c.Version != "" && !packageRelease.MatchString(c.Version) {
		return false
	}
	v := c.Version
	for key, x := range props {
		switch key {
		case detect.PropInstanceKey:
			if kind != "npm" && kind != "pnpm" || modern && (!instancePattern.MatchString(x) || strings.Trim(x, "0") == "") || !modern && !oldInstance.MatchString(x) {
				return false
			}
		case detect.PropUnresolvedVersion:
			if v != "" || len(x) > 64 || !release.MatchString(x) {
				return false
			}
			v = x
		case detect.PropComposerType, detect.PropInstallerName:
			if kind != "composer" || !cms.NamePattern.MatchString(x) {
				return false
			}
		case detect.PropShopwarePluginClass:
			if kind != "composer" || !pluginClass.MatchString(x) {
				return false
			}
		case detect.PropDependencyScope:
			if x != "unknown" {
				return false
			}
		case "cdx:npm:package:development", "cdx:composer:package:isDevRequirement":
			if x != "true" {
				return false
			}
		default:
			return false
		}
	}
	base := prefix + c.Name + "@" + v
	if c.BOMRef != base && !(modern && digestKey(props[detect.PropInstanceKey]) && c.BOMRef == base+"/"+props[detect.PropInstanceKey]) {
		return false
	}
	switch kind {
	case "composer":
		vendor, name, _ := strings.Cut(strings.ToLower(c.Name), "/")
		return cms.ComposerNamePattern.MatchString(strings.ToLower(c.Name)) && (c.Purl == bom.Purl("composer", vendor, name, c.Version, nil) || c.Purl == bom.Purl("composer", vendor, name, "", nil) && (strings.HasPrefix(strings.ToLower(c.Version), "dev-") || strings.HasSuffix(strings.ToLower(c.Version), "-dev")))
	case "npm", "pnpm":
		return pkgToken.MatchString(c.Name) && c.Purl == bom.NpmPurl(c.Name, c.Version)
	}
	return false
}

func validLabel(cfg *config.Config, a listEntry) bool {
	if a.Label == "app-"+a.Key[:6] {
		return true
	}
	return !cfg.NoNames && !cfg.DiscoveryNoLabels && a.Owner == OwnerSystem && a.Origin != OriginHome && labelPattern.MatchString(a.Label) && !strings.HasPrefix(a.Label, "app-") && !generic[a.Label] && !instanceLike.MatchString(a.Label)
}

var instanceLike = regexp.MustCompile("^[a-f0-9]{12,}$")

func validate(cfg *config.Config, l list, inv inventory, obs Observations) (Found, error) {
	// Reuse the public-module rules, but never open the discovery salt in
	// the sender. A validation-only policy exports no keys.
	var salt [32]byte
	rand.Read(salt[:])
	policy, err := cfg.Names(salt[:], nil)
	if err != nil {
		return Found{}, invalid
	}
	return validateWithNames(cfg, l, inv, obs, policy)
}

func validateWithNames(cfg *config.Config, l list, inv inventory, obs Observations, policy *identity.Policy) (Found, error) {
	if l.Reason == Writable || l.Reason == CheckFailed {
		if len(l.Applications) != 0 || len(inv.Components) != 0 || len(inv.Targets) != 0 || obs.Processes != nil || obs.Resources != nil || obs.Ports != nil {
			return Found{}, invalid
		}
		// B fails before reading config. Its empty generation can never supply data.
		cfg = &config.Config{}
	}
	if l.KeyID != "" && (!digestKey(l.KeyID) || l.Reason != "") {
		return Found{}, invalid
	}
	if l.Version != 4 || l.Collect == nil || !slices.Equal(cfg.EffectiveCollect(), l.Collect) || cfg.ConfiguredOnly() != l.ConfiguredOnly ||
		cfg.NoNames != l.NoNames || cfg.DiscoveryNoLabels != l.NoLabels ||
		l.Applications == nil || inv.Components == nil || inv.Targets == nil || len(l.Applications) > maxApplications || len(inv.Components) < len(l.Applications) || len(inv.Targets) > 10000 ||
		l.SkippedPersons < 0 || l.SkippedPersons > maxListed || l.SkippedHomes < 0 || l.SkippedHomes > 8192 || l.CopyFailed < 0 || l.CopyFailed > maxListed ||
		l.Containers != ContainersAbsent && l.Containers != ContainersCollected && l.Containers != ContainersNotCollected ||
		len(l.ContentDirs) > config.MaxContentDirs || (len(l.ContentDirs) == 0 && l.ContentDirsOf != "") || (len(l.ContentDirs) > 0 && !keyPattern.MatchString(l.ContentDirsOf)) {
		return Found{}, invalid
	}
	if !cfg.Enabled("containers") && l.Containers != ContainersNotCollected || l.Containers == ContainersCollected && (cfg.Collect != nil || cfg.ContainerList == "") {
		return Found{}, invalid
	}
	if !cfg.Enabled("applications") && !cfg.Enabled("cms") && !configuredApps(cfg) && len(l.Applications) != 0 {
		return Found{}, invalid
	}
	for _, v := range l.ContentDirs {
		if !contentDirStatuses[v] {
			return Found{}, invalid
		}
	}
	switch l.Reason {
	case "":
	case Writable, CheckFailed, "mount_skipped", "budget_exhausted", "unreadable", "path_changed":
		if len(l.Applications) != 0 || len(inv.Components) != 0 || len(inv.Targets) != 0 || obs.Processes != nil || obs.Resources != nil || obs.Ports != nil {
			return Found{}, invalid
		}
	default:
		return Found{}, invalid
	}
	f := Found{ListVersion: 4, KeyID: l.KeyID, Written: l.Collected, Reason: l.Reason, Targets: inv.Targets, Observations: obs, Limited: l.Limited, SkippedPersons: l.SkippedPersons, SkippedHomes: l.SkippedHomes, CopyFailed: l.CopyFailed, Containers: l.Containers, ContentDirs: l.ContentDirs, ContentDirsOf: l.ContentDirsOf, Document: bom.New()}
	f.source = inv.Source
	targets := map[string]detect.Target{}
	for _, t := range inv.Targets {
		if !targetOK(t) || targets[t.ID].ID != "" || t.ID == "" {
			return Found{}, invalid
		}
		targets[t.ID] = t
	}
	treeTargets := map[string]detect.Target{}
	slots, ok := checkEnumeration(cfg, targets)
	if !ok || !containerBindings(cfg, targets, slots, treeTargets) || !validObservationSlots(cfg, obs, slots, policy) {
		return Found{}, invalid
	}
	f.Targets = nil
	for _, t := range inv.Targets {
		if t.Kind == detect.KindPackageDatabase && t.ID == "packages" {
			f.debTarget = &t
			f.debOffers = map[string][]bom.Property{}
		} else {
			f.Targets = append(f.Targets, t)
		}
	}
	for id, t := range targets {
		if t.Kind == detect.KindPackageDatabase && databasePrefix(id) != "" {
			if t.RefPrefix != databasePrefix(id) {
				return Found{}, invalid
			}
			if t.Status == "read" || t.Status == "partial" || t.Status == "truncated" {
				treeTargets[t.RefPrefix] = t
			}
			delete(targets, id)
			continue
		}
		group := readerGroup(id, t.Kind)
		if group == "" {
			continue
		}
		if !cfg.Enabled(group) && (t.Status != "not_collected" || t.Skipped != 0 || len(t.Reasons) > 0) {
			return Found{}, invalid
		}
		if t.Kind == "container_list" {
			if t.RefPrefix != "" || t.Status == "read" {
				return Found{}, invalid
			}
		} else {
			if t.RefPrefix != id+"/" {
				return Found{}, invalid
			}
			if t.Status == "read" || t.Status == "partial" || t.Status == "truncated" {
				treeTargets[t.RefPrefix] = t
			}
		}
		delete(targets, id)
	}
	seen, labels, instances := map[string]bool{}, map[string]bool{}, map[identity.InstanceKey]bool{}
	structural := cmsOnly(cfg)
	for _, app := range cfg.Applications {
		if !structural {
			seen[app.Service] = true
		}
	}
	kinds := map[string]bool{}
	for _, p := range readers.LockfilePatterns() {
		kinds[wireKind(p.Kind)] = true
	}
	manual := map[string]config.Application{}
	for _, entry := range cfg.Applications {
		if !entry.Discovered && cfg.CheckApplication(entry) {
			manual[configuredID(entry)] = entry
		}
	}
	projected := map[string]bool{}
	for i, a := range l.Applications {
		if !keyPattern.MatchString(a.Key) || seen[a.Key] || !digestKey(string(a.Instance)) || instances[a.Instance] {
			return Found{}, invalid
		}
		seen[a.Key], instances[a.Instance] = true, true
		if structural {
			if !digestKey(l.KeyID) {
				return Found{}, invalid
			}
			c := inv.Components[i]
			active, err := structuralCMS(a, c, targets, cfg.NoNames)
			if err != nil {
				return Found{}, err
			}
			if active {
				f.Document.Components = append(f.Document.Components, c)
			}
			continue
		}
		enabled := cfg.Enabled("applications")
		var service string
		if a.Binding != "" {
			entry, ok := manual[a.Binding]
			expected := slices.Clone(configuredKinds(cfg, entry))
			slices.Sort(expected)
			// Existing private registry readers may add installed Python
			// evidence. Open configured locks never reach those readers.
			actual := a.Kind
			if cfg.NoNames && enabled && len(actual) == len(expected)+1 && actual[len(expected)] == "pypi" {
				actual = actual[:len(expected)]
			}
			if !ok || len(a.CMS) != 0 && !cfg.Enabled("cms") || !slices.Equal(expected, actual) {
				return Found{}, invalid
			}
			enabled = true
			delete(manual, a.Binding)
			if !cfg.NoNames {
				service = entry.Service
			}
		}
		if !enabled && len(a.Kind) != 0 {
			return Found{}, invalid
		}
		_, originOK := originRank[a.Origin]
		if !originOK || !ownerPattern.MatchString(a.Owner) || !validLabel(cfg, a) || labels[a.Label] || len(a.Kind)+len(a.CMS) == 0 || len(a.Kind) > len(kinds) || len(a.CMS) > 8 {
			return Found{}, invalid
		}
		labels[a.Label] = true
		root := "app:" + a.Key
		var configuredTarget detect.Target
		var siteTargets []detect.Target
		prefixes := map[string]string{}
		for _, cmsTarget := range []bool{false, true} {
			group, id, kind, base, items := "applications", "lockfile:", detect.KindLockfile, root+"/", a.Kind
			if cmsTarget {
				group, id, kind, base, items = "cms", "cms:", detect.KindCMSExtensions, root+"/cms/", a.CMS
			}
			for _, x := range items {
				if cmsTarget && x != "wordpress" && x != "shopware" && !extraCMS.MatchString(x) || !cmsTarget && !kinds[x] {
					return Found{}, invalid
				}
				key := id + a.Key + ":" + x
				t, ok := targets[key]
				prefix := base + x + "/"
				if !ok || t.Kind != kind || t.RefPrefix != prefix || !(cfg.Enabled(group) || group == "applications" && enabled) && t.Status != "not_collected" {
					return Found{}, invalid
				}
				if t.Status == "read" || t.Status == "partial" || t.Status == "truncated" {
					prefixes[prefix] = x
				}
				if service != "" {
					if cmsTarget {
						siteTargets = append(siteTargets, t)
					} else {
						configuredTarget = t
					}
					projected[key] = true
				}
				delete(targets, key)
			}
		}
		c := inv.Components[i]
		props, ok := properties(c)
		if !ok || c.Name != a.Label || c.Type != "application" || c.BOMRef != root || c.Scope != "" || c.Version != "" || c.Purl != "" || props[detect.PropApplicationKey] != a.Key || props[detect.PropApplicationLabel] != a.Label || props[detect.PropDiscovered] != "true" || props[detect.PropApplicationOrigin] != a.Origin || props[detect.PropApplicationOwner] != a.Owner {
			return Found{}, invalid
		}
		modern := cfg.Collect != nil || cfg.NoNames
		if modern {
			if props[detect.PropInstanceKey] != string(a.Instance) {
				return Found{}, invalid
			}
			delete(props, detect.PropInstanceKey)
		}
		direct, known := props[detect.PropDirectKnown]
		if known {
			delete(props, detect.PropDirectKnown)
			ks := strings.Split(direct, ",")
			for j, k := range ks {
				if !slices.Contains(a.Kind, k) || slices.Contains(ks[:j], k) {
					return Found{}, invalid
				}
			}
		}
		if len(props) != 5 {
			return Found{}, invalid
		}
		refs := map[string]bool{}
		for _, kid := range c.Components {
			valid := false
			for prefix, kind := range prefixes {
				if strings.HasPrefix(kid.BOMRef+"/", prefix) {
					valid = validChild(kid, kind, prefix, refs, modern || inv.JSProof != "", cfg.NoNames)
					break
				}
			}
			if !valid {
				return Found{}, invalid
			}
		}
		if known {
			deps := []string{}
			for j, r := range a.Direct {
				if !refs[r] || j > 0 && r <= a.Direct[j-1] || strings.HasPrefix(r, root+"/cms/") {
					return Found{}, invalid
				}
				deps = append(deps, r)
			}
			if service == "" {
				f.Document.Dependencies = append(f.Document.Dependencies, bom.Dependency{Ref: root, DependsOn: deps})
			}
		} else if len(a.Direct) > 0 {
			return Found{}, invalid
		}
		if service != "" {
			if len(siteTargets) != 0 {
				f.configuredCMS(service, c, siteTargets)
			}
			if len(a.Kind) != 0 {
				if err := f.configuredLock(service, a, c, known, configuredTarget); err != nil {
					return Found{}, err
				}
			}
			continue
		}
		f.Document.Components = append(f.Document.Components, c)
		f.Applications = append(f.Applications, config.Application{Service: a.Key, Key: a.Key, Label: a.Label, Owner: a.Owner, Origin: a.Origin, Kind: a.Kind, CMS: a.CMS, CMSAware: true, Discovered: true})
	}
	if len(projected) != 0 {
		f.Targets = slices.DeleteFunc(slices.Clone(f.Targets), func(t detect.Target) bool { return projected[t.ID] })
	}
	refs := map[string]bool{}
	for _, tree := range inv.Components[len(l.Applications):] {
		t, ok := treeTargets[targetPrefix(tree.BOMRef)]
		if !ok {
			return Found{}, invalid
		}
		if strings.HasPrefix(t.ID, "container:") {
			if !validVariant(tree, t, slots, refs, policy) {
				return Found{}, invalid
			}
		} else if t.Kind == detect.KindPackageDatabase {
			evidence := tree
			if t.ID == "packages" {
				evidence.Properties = nil
			}
			if refs[tree.BOMRef] || !databaseComponent(evidence, t.ID) {
				return Found{}, invalid
			}
			refs[tree.BOMRef] = true
			if t.ID == "packages" {
				if !validOffer(t, tree) {
					return Found{}, invalid
				}
				f.debOffers[tree.Purl] = tree.Properties
				continue
			}
		} else if !hostTree(tree) || !validTree(tree, t.RefPrefix, t.Kind, cfg.NoNames, 1, refs, policy) {
			return Found{}, invalid
		}
		f.Document.Components = append(f.Document.Components, tree)
	}
	if len(targets) != 0 {
		return Found{}, invalid
	}
	return f, nil
}

// Scan evaluates manifests in the discovery process. A failed final check
// discards the entire view, including its counters, before publication.
type Scan struct {
	Legacy   bool
	Now      func() time.Time
	Store    Store
	Config   *config.Config
	Attempt  Attempt
	Budget   *readers.Budget
	Accounts fsaccess.Accounts
	Root     string
	IsPerson func(uint32) bool
	Files    fsaccess.FS
	Dry      bool
}

func (s Scan) Run(reason string) (Result, error) {
	cfg := s.Config
	stamp := Stamp{Generation: s.Attempt.Generation}
	var l list
	var inv inventory
	var obs Observations
	var result Result
	var policy *identity.Policy
	gap := func(cause string) {
		result = Result{Reason: cause, Containers: ContainersNotCollected, ContentDirsOf: ContentDirsFingerprint(nil), Retry: cause == "mount_skipped", Limited: cause == "budget_exhausted"}
		l, inv, obs = assemble(nil, &result, cfg, stamp)
	}
	if reason != "" {
		gap(reason)
	} else {
		salt, err := s.Store.Salt()
		if err != nil {
			if !s.Dry {
				return Result{}, invalid
			}
			salt = make([]byte, 32)
			rand.Read(salt)
		}
		names, err := cfg.Names(salt, s.Accounts.Homes)
		if err != nil {
			return Result{}, invalid
		}
		policy = names
		if !cfg.Enabled("applications") && !cfg.Enabled("cms") && !configuredApps(cfg) {
			result = Result{Containers: ContainersNotCollected, ContentDirsOf: ContentDirsFingerprint(nil)}
			if cfg.Enabled("tools") {
				result.SkippedHomes = s.Accounts.Skipped
			}
			l, inv, obs = assemble(nil, &result, cfg, stamp)
		} else {
			// As with a registered reader, retry an unstable path once with a
			// fresh root and the remaining budget. A changed mount instead needs
			// the second service invocation and a new mount namespace.
			for pass := 0; pass < 2; pass++ {
				err = nil
				var v *searchView
				source := s.Files
				if source == nil {
					v, err = newSearchView(s.Budget)
					source = v
				}
				if err == nil {
					files := fsaccess.NewDiscovery(source)
					Allow(files, s.Root)
					result = Find(files, Options{SystemRoot: s.Root, Names: names, Exclude: cfg.DiscoveryExclude, Include: cfg.DiscoveryInclude, Configured: Configured(cfg), Legacy: s.Legacy,
						Salt: salt, IsPerson: s.IsPerson, ContainerList: cfg.Collect == nil && cfg.ContainerList != "" && cfg.Enabled("containers"), ContainersOff: !cfg.Enabled("containers"), CMSOff: !cfg.Enabled("cms"), AppsOff: !cfg.Enabled("applications"), CMSContentDirs: cfg.CMSContentDirs})
					finder := &finder{files: files, options: Options{SystemRoot: s.Root, Names: names, Salt: salt, IsPerson: s.IsPerson}}
					var bindings map[string]string
					if !s.Legacy {
						bindings = finder.configured(cfg, &result)
					}
					result.SkippedHomes = s.Accounts.Skipped
					result.cmsOnly = cmsOnly(cfg)
					if result.cmsOnly {
						for i := range result.Applications {
							app := &result.Applications[i]
							app.Label = "app-" + app.Key[:6]
						}
					}
					l, inv, obs = assembleSources(files, &result, cfg, stamp, true, names, bindings)
					if cfg.Collect != nil || cfg.NoNames {
						err = instancesForSelection(names, result.Applications, &inv)
						if err == nil && cfg.NoNames {
							err = protectApplications(names, result.Applications, &l, &inv)
						}
					}
					if v != nil {
						if v.failure != nil {
							err = v.failure
						}
						if closed := v.root.Close(); closed != nil {
							err = closed
						}
						if v.truncated {
							result.Limited = true
							l.Limited = true
						}
						if v.root.Stats().InvalidNames != 0 {
							result.CopyFailed++
							l.CopyFailed++
						}
					}
				}
				if pass == 0 && source != nil && errors.Is(err, fsaccess.ErrChanged) && s.Budget.Active() {
					continue
				}
				break
			}
			if err != nil {
				switch {
				case errors.Is(err, fsaccess.ErrMountChanged), errors.Is(err, fsaccess.ErrMountSkipped):
					gap("mount_skipped")
				case errors.Is(err, errBudget):
					gap("budget_exhausted")
				case errors.Is(err, fsaccess.ErrChanged):
					gap("path_changed")
				default:
					gap("unreadable")
				}
			}
		}
		// Never mix an alternate filesystem view with ambient host readers.
		if result.Reason == "" && s.Root == "" {
			reg, err := readers.New(cfg, names, s.Budget)
			if err != nil {
				return Result{}, invalid
			}
			place := readers.Place{Slot: identity.Host, Homes: s.Accounts.Homes}
			for _, app := range result.Applications {
				if app.Configured && !cfg.NoNames && app.cmsSite == 0 {
					// Open configured JS inputs authorize only their named lockfile.
					continue
				}
				registered := registeredApplication(app, true)
				switch {
				case app.cmsSite > 0 && (!app.Configured || !cfg.NoNames):
					registered.CMSOnly = new(true)
				case app.Configured && app.cmsSite == 0:
					registered.CMSOnly = new(false)
				}
				place.Applications = append(place.Applications, registered)
			}
			targets, report, err := s.runRegistry(reg, place, names, &obs, &inv)
			if err != nil {
				return Result{}, err
			}
			result.Retry, err = attachReaders(&l, &inv, targets, names, place)
			result.Retry = result.Retry || report.Retry
			if report.List.ID != "" {
				if err == nil {
					err = attachContainers(&inv, report)
				}
			}
			if err != nil {
				return Result{}, err
			}
		}
	}
	if s.Dry {
		return result, nil
	}
	return s.finish(l, inv, obs, result, policy)
}

// Take a single wall-clock sample after all readers have finished. The
// start of the attempt and the budget shared with a retry remain unchanged.
func (s Scan) finish(l list, inv inventory, obs Observations, result Result, policy *identity.Policy) (Result, error) {
	now := s.Now
	if now == nil {
		now = time.Now
	}
	collected := now().UTC()
	start := s.Store.Now.UTC()
	if start.IsZero() || collected.Before(start) || collected.Sub(start) > 15*time.Minute {
		return Result{}, invalid
	}
	stamp := Stamp{Generation: s.Attempt.Generation, Collected: collected}
	l.Stamp, inv.Stamp, obs.Stamp = stamp, stamp, stamp
	if policy != nil && result.Reason == "" {
		l.KeyID = policy.KeyID()
		if needsSourceProof(l, inv) {
			inv.JSProof = jsProof(l)
		}
		if !digestKey(l.KeyID) {
			return Result{}, invalid
		}
	}
	if result.cmsOnly {
		restrictCMS(&l, &inv)
		result.CopyFailed = l.CopyFailed
	}
	if result.Retry || l.CopyFailed != 0 {
		inv.javaRuns = nil
	}
	if err := pack(&inv, l.Applications); err != nil {
		return Result{}, err
	}
	for i := range l.Applications {
		a := &l.Applications[i]
		kept := map[string]bool{}
		for _, c := range inv.Components[i].Components {
			kept[c.BOMRef] = true
		}
		a.Direct = slices.DeleteFunc(a.Direct, func(id string) bool { return !kept[id] })
	}
	if _, err := validateWithNames(s.Config, l, inv, obs, policy); err != nil {
		return Result{}, err
	}
	return result, s.Store.publish(s.Attempt, l, inv, obs, result, s.Budget)
}

// Claim runs under the sender's state lock. No discovery activation can
// authorize a second send, even after a crash between reservation and POST.
func Claim(dir, activation string) bool {
	if !activationPattern.MatchString(activation) {
		return false
	}
	d, err := pin(dir)
	if err != nil {
		return false
	}
	defer d.Close()
	const name = "discovery.used"
	if st, err := d.Metadata(name); err == nil {
		data, err := (Store{UID: uint32(os.Geteuid()), GID: st.GID}).read(d, name, 0640, 32)
		if err != nil || !activationPattern.Match(data) || string(data) == activation {
			return false
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	return (Store{Dir: dir}).replace(name, []byte(activation)) == nil
}

// Only detect's three standard host manifests can be suppressed in the
// registry. Installed metadata in a subdirectory is independent evidence.
func registeredApplication(app Application, host bool) readers.Application {
	a := readers.Application{Key: app.Key, Dir: app.Dir, Discovered: !app.Configured}
	if host {
		for _, kind := range app.Kind {
			if file := app.Lockfiles[kind]; file != "" && config.LockfileNames[kind] == file {
				a.Covered = append(a.Covered, file)
			}
		}
	}
	return a
}

// These bound adapters return read only after acquiring their own
// primary source. The registry still checks its lease and root on return.
func primaryAdapter(read contract.Reader) contract.Reader {
	return func(in contract.Input) contract.Result {
		out := read(in)
		out.PrimaryRead = out.Status == "read"
		return out
	}
}

func pending(contract.Input) contract.Result { return contract.Result{Status: "not_collected"} }

// The registry lends each container search callback a fresh, checked host view.
// Reader leases stay inside Run, even during late process checks.
func (s Scan) runRegistry(reg *readers.Registry, place readers.Place, names *identity.Policy, obs *Observations, inv *inventory) ([]readers.Target, containers.Report, error) {
	ctx := context.Background()
	cfg := s.Config
	policy := fsaccess.Policy{}
	enabled := cfg.Enabled("containers") && cfg.ContainerList == ""
	search := &observe.Search{Policy: policy, Lookup: func(int) observe.Location { return observe.Location{} }, Incomplete: true, Containers: enabled}
	adapters := readers.Adapters{Containers: pending, WordPress: pending, Shopware: pending, Processes: pending, Resources: pending, Ports: pending}
	var cs *containers.Search
	if enabled || cfg.Enabled("processes") || cfg.Enabled("resources") || cfg.Enabled("ports") {
		src := mounts.Source{PIDs: policy.PIDs, Host: reg.WithHost, Network: func(pid int) uint64 {
			id, err := policy.NetworkInode(pid)
			if err != nil {
				return 0
			}
			return id
		}}
		cs = containers.New(containers.Options{Hung: reg.Hung, Source: src, Enabled: enabled, Owner: s.Accounts.ListUID,
			Packages: noPackageProof,
			Passwd: func(p readers.Place) ([]byte, error) {
				var data []byte
				err := reg.WithPlace(ctx, p, func(in contract.Input) error {
					view, ok := in.Files.(interface{ ContainerPasswd() ([]byte, error) })
					if !ok {
						return fsaccess.ErrDenied
					}
					var err error
					data, err = view.ContainerPasswd()
					return err
				})
				if err != nil {
					return nil, err
				}
				return data, nil
			},
		})
		search.Lookup, search.Starts, search.Incomplete = cs.Lookup, cs.Starts(), cs.Incomplete()
		place.NetworkPIDs = cs.NetworkPIDs()
		adapters.Containers = primaryAdapter(cs.Read)
	}
	adapters.Processes, adapters.Resources, adapters.Ports = primaryAdapter(search.Processes), primaryAdapter(search.Resources), primaryAdapter(search.Ports)
	if reg.Hung() {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		// A cancelled registry enumerates the remaining targets as truncated
		// without opening another root.
		if err := reg.Bind(bindCMS(adapters, place, inv)); err != nil {
			return nil, containers.Report{}, invalid
		}
		ts, retry := splitObservations(reg.Run(ctx, place), obs)
		report := containers.Report{Retry: retry}
		if enabled {
			report = truncatedContainers()
			ts = slices.DeleteFunc(ts, func(t readers.Target) bool { return t.ID == "containers" })
		}
		return ts, report, nil
	}
	if err := reg.Bind(bindCMS(adapters, place, inv)); err != nil {
		return nil, containers.Report{}, invalid
	}
	targets := reg.Run(ctx, place)
	obs.Values = search.Confirm(targets)
	var report containers.Report
	targets, report.Retry = splitObservations(targets, obs)
	for _, t := range targets {
		if t.ID == "containers" && enabled {
			retry := report.Retry
			if reg.Hung() {
				report = truncatedContainers()
			} else {
				report = cs.Collect(t, func(p readers.Place) []readers.Target { return s.containerReaders(ctx, reg, p, names) })
			}
			if reg.Hung() {
				report = truncatedContainers()
				obs.Values = observe.Values{}
				for i, x := range obs.Targets {
					if cfg.Enabled(x.ID) {
						x.Status = "truncated"
						x.Reasons = []string{"budget_exhausted"}
						x.Skipped = max(1, x.Skipped)
						obs.Targets[i] = x
					}
				}
			}
			if report.Retry && report.List.Slots == nil {
				// A changed list invalidates process attribution, even if a second
				// attempt cannot start because the shared budget is exhausted.
				obs.Values = observe.Values{}
				for i, x := range obs.Targets {
					if cfg.Enabled(x.ID) {
						x.Status = "not_collected"
						x.Reasons = []string{"list_changed"}
						obs.Targets[i] = x
					}
				}
			}
			report.Retry = report.Retry || retry
			break
		}
	}
	if enabled {
		targets = slices.DeleteFunc(targets, func(t readers.Target) bool { return t.ID == "containers" })
	}
	return targets, report, nil
}

// Measurements, including their changing coverage counts, must never
// participate in the inventory checksum. Keep mount retries independent.
func splitObservations(targets []readers.Target, obs *Observations) ([]readers.Target, bool) {
	var retry bool
	rest := slices.DeleteFunc(targets, func(t readers.Target) bool {
		for i, x := range obs.Targets {
			if t.ID != x.ID {
				continue
			}
			x.Status, x.Skipped = t.Status, t.Skipped
			if t.AccessReason == "mount_changed" || t.AccessReason == "mount_skipped" {
				retry = true
				x.Status, t.Reason = "not_collected", "mount_skipped"
			}
			if t.Reason != "" {
				x.Reasons = []string{t.Reason}
			}
			obs.Targets[i] = x
			return true
		}
		return false
	})
	return rest, retry
}

// Only the fixed os-release proof uses this view while NewContainer is
// opening a root. Both the reader's check and Close must succeed.
type releaseView struct {
	contract.View
	files  fsaccess.FS
	budget *readers.Budget
}
type releaseFile struct {
	fsaccess.File
	budget *readers.Budget
}

func (f releaseFile) ReadAll(limit int64) ([]byte, error) {
	if limit != 64<<10 {
		return nil, contract.ErrBudget
	}
	n := f.budget.DiscoveryClaim(int(limit) + 1)
	if n < int(limit)+1 {
		f.budget.DiscoveryRefund(n)
		return nil, contract.ErrBudget
	}
	b, err := io.ReadAll(io.LimitReader(f.File, limit+1))
	f.budget.DiscoveryRefund(n - len(b))
	if int64(len(b)) > limit {
		return nil, contract.ErrTooLarge
	}
	return b, err
}
func (v releaseView) WithFile(p string, lim contract.Limits, fn func(contract.File) error) error {
	if p != "/etc/os-release" && p != "/usr/lib/os-release" || lim.Read != 64<<10 || lim.Checksum {
		return fsaccess.ErrDenied
	}
	if !v.budget.DiscoveryOpen() {
		return contract.ErrBudget
	}
	f, err := v.files.Open(p)
	if err != nil {
		return err
	}
	file, ok := f.(fsaccess.File)
	if !ok {
		f.Close()
		return fsaccess.ErrUnreadable
	}
	err = fn(releaseFile{file, v.budget})
	if closeErr := f.Close(); closeErr != nil {
		return closeErr
	}
	return err
}

func (s Scan) containerApps(p readers.Place, names *identity.Policy) (list, inventory, []readers.Application, error) {
	v := &searchView{budget: s.Budget}
	proving := true
	rule := fsaccess.Policy{Volume: p.Volume, LocalOverlay: p.LocalOverlay, CheckProcess: func() error { return p.CheckProcess(context.Background()) }, Allow: func(path string) bool {
		if proving {
			return path == "/etc/os-release" || path == "/usr/lib/os-release"
		}
		v.resolved = path
		return v.opening == "" || path == v.opening
	}}
	var err error
	v.root, err = fsaccess.NewContainer(p.PID, rule, func(f fsaccess.FS) (bool, error) { return p.Prove(releaseView{files: f, budget: s.Budget}) })
	if err != nil {
		return list{}, inventory{}, nil, err
	}
	proving = false
	files := fsaccess.NewDiscovery(v)
	Allow(files, "")
	result := Find(files, Options{Slot: p.Slot, Names: names, IsPerson: func(uid uint32) bool { return uid >= 1000 && uid != 65534 }, ContainersOff: true, AppsOff: !s.Config.Enabled("applications"), CMSOff: !s.Config.Enabled("cms")})
	l, inv, _ := assembleAt(files, &result, s.Config, Stamp{}, false)
	instanceErr := instancesAt(names, p.Slot, result.Applications, &inv)
	if closed := v.root.Close(); closed != nil {
		return list{}, inventory{}, nil, closed
	}
	if v.failure != nil {
		return list{}, inventory{}, nil, v.failure
	}
	if instanceErr != nil {
		return list{}, inventory{}, nil, instanceErr
	}
	if err := p.CheckProcess(context.Background()); err != nil {
		return list{}, inventory{}, nil, err
	}
	l.Limited = l.Limited || v.truncated || v.root.Stats().InvalidNames != 0
	apps := make([]readers.Application, 0, len(result.Applications))
	for _, a := range result.Applications {
		apps = append(apps, registeredApplication(a, false))
	}
	return l, inv, apps, nil
}

// Convert the same local targets used on the host into rows before grouping
// container copies. A failed view must not contribute even one component.
func (s Scan) containerReaders(ctx context.Context, reg *readers.Registry, p readers.Place, names *identity.Policy) []readers.Target {
	return s.containerRows(ctx, reg, p, names, s.containerApps)
}

type containerRegistry interface {
	Hung() bool
	Bind(readers.Adapters) error
	Run(context.Context, readers.Place) []readers.Target
}

func (s Scan) containerRows(ctx context.Context, reg containerRegistry, p readers.Place, names *identity.Policy, apps func(readers.Place, *identity.Policy) (list, inventory, []readers.Application, error)) []readers.Target {
	prefix := "container:" + string(p.Slot) + "/"
	gap := readers.Target{ID: prefix + "discovery", Kind: "discovery", Slot: p.Slot, Status: "read"}
	var l list
	var inv inventory
	if s.Config.Enabled("applications") || s.Config.Enabled("cms") {
		var err error
		for pass := 0; pass < 2; pass++ {
			l, inv, p.Applications, err = apps(p, names)
			if !errors.Is(err, fsaccess.ErrChanged) {
				break
			}
		}
		switch {
		case errors.Is(err, fsaccess.ErrMountChanged):
			gap.AccessReason = "mount_changed"
			gap.Status = "stale"
		case errors.Is(err, fsaccess.ErrMountSkipped):
			gap.AccessReason = "mount_skipped"
			gap.Status = "not_collected"
		case errors.Is(err, fsaccess.ErrChanged):
			gap.AccessReason = "path_changed"
			gap.Status = "stale"
		case errors.Is(err, fsaccess.ErrWrongRoot):
			gap.AccessReason = "wrong_root"
			gap.Status = "unreadable"
		case errors.Is(err, fsaccess.ErrEmptyRoot):
			gap.AccessReason = "empty_root"
			gap.Status = "unreadable"
		case errors.Is(err, contract.ErrBudget), errors.Is(err, errBudget):
			gap.Status = "truncated"
			gap.Reason = "budget_exhausted"
			gap.Skipped = 1
		case err != nil:
			gap.Status = "unreadable"
		case l.Limited:
			gap.Status = "truncated"
			gap.Skipped = 1
		case l.SkippedPersons+l.CopyFailed > 0:
			gap.Status = "partial"
			gap.Skipped = l.SkippedPersons + l.CopyFailed
		}
		if err != nil {
			return []readers.Target{gap}
		}
	}
	if reg.Hung() {
		gap.Status, gap.Reason, gap.Skipped = "truncated", "budget_exhausted", 1
		return []readers.Target{gap}
	}
	if reg.Bind(bindCMS(readers.Adapters{Containers: pending, Processes: pending, Ports: pending, Resources: pending}, p, &inv)) != nil {
		gap.Status, gap.Skipped = "unreadable", 0
		return []readers.Target{gap}
	}
	rows := []readers.Target{gap}
	var extra []readers.Target
	for _, r := range reg.Run(ctx, p) {
		if r.AccessReason == "mount_changed" || r.AccessReason == "path_changed" {
			gap.Status, gap.AccessReason, gap.Skipped = "stale", r.AccessReason, 0
			return []readers.Target{gap}
		}
		if r.AccessReason != "" || r.Kind == "package_database" || r.Kind == "os_release" {
			rows = append(rows, r)
			continue
		}
		r.ID = strings.TrimPrefix(r.ID, prefix)
		extra = append(extra, r)
	}
	// attachReaders requests a host retry only for access reasons. Those
	// never enter extra. A failed merge cannot prove a change of view.
	if retry, err := attachReaders(&l, &inv, extra, names, p); err != nil || retry {
		gap.Status, gap.Skipped = "unreadable", 0
		return []readers.Target{gap}
	}
	confirmShopware(&inv)
	byPrefix := map[string]int{}
	for _, t := range inv.Targets {
		r := readers.Target{ID: prefix + t.ID, Kind: t.Kind, Status: t.Status, Slot: p.Slot, Skipped: t.Skipped}
		if len(t.Reasons) > 0 {
			r.Reason = t.Reasons[0]
		}
		byPrefix[t.RefPrefix] = len(rows)
		rows = append(rows, r)
	}
	add := func(c bom.Component) {
		id, _, _ := strings.Cut(c.BOMRef, "/")
		base := id + "/"
		if strings.HasPrefix(id, "app:") {
			fields := strings.SplitN(c.BOMRef, "/", 4)
			if len(fields) < 3 {
				return
			}
			base += fields[1] + "/"
			if fields[1] == "cms" {
				base += fields[2] + "/"
			}
		}
		if idx, ok := byPrefix[base]; ok {
			rows[idx].Components = append(rows[idx].Components, c)
		}
	}
	for _, c := range inv.Components {
		if strings.HasPrefix(c.BOMRef, "app:") {
			for _, child := range c.Components {
				add(child)
			}
		} else {
			add(c)
		}
	}
	return rows
}

func validObservationSlots(cfg *config.Config, o Observations, slots map[string]int, policy *identity.Policy) bool {
	if len(o.Targets) != 3 {
		return false
	}
	for i, kind := range []string{"processes", "resources", "ports"} {
		t := o.Targets[i]
		data := []bool{o.Processes != nil, o.Resources != nil, o.Ports != nil}[i]
		if t.ID != kind || t.Kind != kind || !targetOK(t) || t.RefPrefix != "" || !cfg.Enabled(kind) && t.Status != "not_collected" || data != (t.Status == "read") && t.Status != "partial" && t.Status != "truncated" {
			return false
		}
	}
	owner := func(x string) bool {
		if x == "root" || x == "person" {
			return true
		}
		n, err := strconv.Atoi(strings.TrimPrefix(x, "system:"))
		return err == nil && n > 0 && n < 1000 && "system:"+strconv.Itoa(n) == x
	}
	if p := o.Processes; p != nil {
		if len(p.Groups) > 2000 || p.Groups == nil || p.KernelThreads < 0 {
			return false
		}
		seen := map[string]bool{}
		for _, g := range p.Groups {
			if g.Slot != "" && slots[string(g.Slot)] == 0 || g.CPU < 0 || g.Count <= 0 || !owner(g.Owner) {
				return false
			}
			if g.Name != "" {
				if cfg.NoNames || g.Key != "" || !slices.Contains([]string{"nginx", "apache2", "postgres", "mysqld", "redis-server", "node", "php-fpm"}, g.Name) {
					return false
				}
			} else if !instancePattern.MatchString(string(g.Key)) {
				return false
			}
			at, err := time.Parse(time.RFC3339, g.OldestStart)
			key := g.Name + string(g.Key) + ":" + g.Owner + ":" + string(g.Slot)
			if err != nil || at.After(o.Collected) || at.UTC().Truncate(time.Minute).Format(time.RFC3339) != g.OldestStart || seen[key] {
				return false
			}
			seen[key] = true
		}
	}
	if r := o.Resources; r != nil {
		if len(r.Filesystems) > 512 || len(r.Slots) > len(slots) || r.Cores <= 0 || r.RAMFree > r.RAM || r.SwapFree > r.Swap {
			return false
		}
		seenSlots := map[identity.SlotKey]bool{}
		for _, m := range r.Slots {
			if slots[string(m.Slot)] == 0 || seenSlots[m.Slot] {
				return false
			}
			seenSlots[m.Slot] = true
		}
		for _, x := range r.Load {
			if x < 0 {
				return false
			}
		}
		seen := map[string]bool{}
		for _, f := range r.Filesystems {
			if !slices.Contains([]string{"ext4", "xfs", "btrfs", "zfs", "vfat"}, f.Type) || f.Free > f.Size || f.Used > f.Size-f.Free {
				return false
			}
			if f.Mount != "" {
				name, err := policy.Local(identity.Mount, identity.Host, f.Mount, identity.Verified)
				if err != nil || cfg.NoNames || f.Key != "" || name.Label != f.Mount {
					return false
				}
			} else if !instancePattern.MatchString(string(f.Key)) {
				return false
			}
			key := f.Mount + string(f.Key)
			if seen[key] {
				return false
			}
			seen[key] = true
		}
	}
	if o.Ports != nil {
		if *o.Ports == nil || len(*o.Ports) > 4096 {
			return false
		}
		seen := map[observe.Port]bool{}
		for _, p := range *o.Ports {
			if p.Port == 0 || p.Slot != "" && slots[string(p.Slot)] == 0 || !owner(p.Owner) || p.Protocol != "tcp" && p.Protocol != "udp" || p.Binding != "loopback" && p.Binding != "any" && p.Binding != "address" || seen[p] {
				return false
			}
			seen[p] = true
		}
	}
	return true
}

var javaToken = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_-]{0,99}([.][A-Za-z0-9_-]{1,100})*$")
var javaRelease = regexp.MustCompile("^[0-9][0-9A-Za-z._-]{0,99}$")
var stdRelease = regexp.MustCompile("^[0-9]+[.][0-9]+([.][0-9]+)?((rc|beta)[0-9]+)?$")
var toolRelease = regexp.MustCompile("^v?[0-9]+([.][0-9]+){1,3}([+-][A-Za-z0-9]+([.-][A-Za-z0-9]+)*)?$")
var cargoToken = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_-]*$")
var publicToken = regexp.MustCompile("^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
var opaqueName = regexp.MustCompile("(?i)^([a-f0-9]{12,}|app-[a-f0-9]{6}(-[0-9]+)?|[0-9]+([.][0-9]+){3})$")
var extensionToken = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")

func validExtensionName(kind, name string, hidden bool) bool {
	if kind == "firstspirit" {
		return name == "Formcentric" || name == "BasicWorkflows" || digestKey(name)
	}
	if hidden {
		return digestKey(name)
	}
	return extensionToken.MatchString(name)
}

func digestKey(k string) bool { return instancePattern.MatchString(k) && strings.Trim(k, "0") != "" }

func validCargo(c bom.Component, base string, hidden bool) bool {
	if c.Type != "library" || len(c.Components) != 0 || !strings.HasPrefix(c.BOMRef, base) {
		return false
	}
	key, version, has := strings.Cut(strings.TrimPrefix(c.BOMRef, base), "@")
	if !digestKey(key) || has != (c.Version != "") || version != c.Version {
		return false
	}
	if hidden && c.Version != "" && !contract.ValidPrivateVersion(c.Version) {
		return false
	}
	if c.Name == key && !hidden {
		return c.Purl == "" && (c.Version == "" || packageRelease.MatchString(c.Version))
	}
	if c.Name == "private" {
		return c.Purl == "" && (c.Version == "" || contract.ValidPrivateVersion(c.Version))
	}
	return (!hidden || identity.PublicPackage("cargo", c.Name)) && len(c.Name) <= 214 && cargoToken.MatchString(c.Name) && !opaqueName.MatchString(c.Name) && toolRelease.MatchString(c.Version) && c.Purl == "pkg:cargo/"+c.Name+"@"+strings.ReplaceAll(c.Version, "+", "%2B")
}

// References must bind each node to its target and to its parent's
// installation. Private identifiers are opaque, never display labels.
func hostTree(c bom.Component) bool {
	for _, p := range c.Properties {
		if p.Name == "secmon:install-place" && p.Value == "container" {
			return false
		}
	}
	for _, nested := range c.Components {
		if !hostTree(nested) {
			return false
		}
	}
	return true
}
func validTree(c bom.Component, prefix, kind string, hidden bool, depth int, refs map[string]bool, policy *identity.Policy) bool {
	if len(c.Version) > 64 || depth > 16 || len(refs) >= 100000 || refs[c.BOMRef] || !strings.HasPrefix(c.BOMRef, prefix) || len(c.BOMRef) > 2048 || c.Scope != "" || c.CPE != "" || len(c.Hashes) > 1 || len(c.Properties) > 3 {
		return false
	}
	// For pipx, validPackage below checks the complete Python release
	// (including an optional epoch) or the stricter private version.
	if (kind != "tools" || prefix != "tools:pipx/") && !release.MatchString(c.Version) {
		return false
	}
	refs[c.BOMRef] = true
	props := map[string]string{}
	for _, p := range c.Properties {
		if _, ok := props[p.Name]; ok {
			return false
		}
		props[p.Name] = p.Value
	}
	key, place := props[detect.PropInstanceKey], props["secmon:install-place"]
	if !digestKey(key) {
		return false
	}
	if kind != "programs" || depth != 1 {
		if len(c.Hashes) != 0 {
			return false
		}
	} else {
		size, err := strconv.ParseUint(props["secmon:program-size"], 10, 63)
		if err != nil || size == 0 || strconv.FormatUint(size, 10) != props["secmon:program-size"] {
			return false
		}
		delete(props, "secmon:program-size")
		for _, h := range c.Hashes {
			if h.Alg != "SHA-256" || !instancePattern.MatchString(h.Content) {
				return false
			}
		}
	}
	if kind == "java_archives" {
		if hidden && c.Name == "private" && c.Group == "" && c.Purl == "" {
			id, v, ok := strings.Cut(strings.TrimPrefix(c.BOMRef, prefix), "@")
			return depth == 1 && len(props) == 1 && len(c.Components) == 0 && c.Type == "library" && prefix == "java_archives:"+key+"/" && ok && digestKey(id) && v == c.Version && javaRelease.MatchString(v)
		}
		return (!hidden || identity.PublicPackage("maven", c.Group)) && depth == 1 && len(props) == 1 && len(c.Components) == 0 && c.Type == "library" && prefix == "java_archives:"+key+"/" &&
			len(c.Group)+len(c.Name) <= 400 && javaToken.MatchString(c.Name) && javaRelease.MatchString(c.Version) && c.BOMRef == prefix+c.Group+"/"+c.Name+"@"+c.Version &&
			(c.Group == "" && c.Purl == "" || javaToken.MatchString(c.Group) && c.Purl == "pkg:maven/"+c.Group+"/"+c.Name+"@"+c.Version)
	}
	if c.Group != "" || len(props) != 2 || !slices.Contains([]string{"system", "person", "opt", "local", "tmp", "container"}, place) {
		return false
	}
	root := prefix + key
	switch {
	case kind == "runtimes":
		return (c.Version == "" || packageRelease.MatchString(c.Version)) && c.Type == "application" && len(c.Components) == 0 && slices.Contains([]string{"php", "nodejs", "python", "jdk", "jre", "openjdk", "temurin", "oracle"}, c.Name) && c.Purl == "" && c.BOMRef == root+"/"+c.Name
	case prefix == "tools:cargo/":
		return validCargo(c, root+"/", hidden)
	case kind == "programs" && depth > 1:
		return validCargo(c, root+"/cargo/", hidden)
	case kind == "tools" && prefix != "tools:go/":
		suffix, ok := strings.CutPrefix(c.BOMRef, root+"/")
		format := strings.TrimSuffix(strings.TrimPrefix(prefix, "tools:"), "/")
		return ok && c.Type == "application" && validPackage(c, format, suffix, hidden) && (place != "person" || hidden || allowedHomeTool(c, ecosystem(format), suffix))
	case kind == "programs":
		if c.Name != "program" {
			if hidden || place == "person" || place == "tmp" {
				return false
			}
			name, err := policy.Local(identity.Program, identity.Host, "/"+c.Name, identity.Verified)
			if err != nil || name.Label == "" || name.Label != c.Name {
				return false
			}
		}
	case kind == "go_binaries" || prefix == "tools:go/":
		if depth > 1 {
			id, ok := strings.CutPrefix(c.BOMRef, root+"/")
			if !ok || c.Type != "library" || len(c.Components) != 0 {
				return false
			}
			if id == "stdlib" {
				return c.Name == "stdlib" && stdRelease.MatchString(c.Version) && c.Purl == "pkg:golang/stdlib@"+c.Version
			}
			if !digestKey(id) {
				return false
			}
			if c.Name == "private" {
				return c.Version == "" && c.Purl == ""
			}
			pkg, err := policy.GoModule(identity.InstanceKey(key), c.Name, c.Version)
			return err == nil && pkg.PublicName != "" && pkg.PublicName == c.Name && pkg.Version != "" && pkg.Version == c.Version && c.Purl == "pkg:golang/"+c.Name+"@"+strings.ReplaceAll(c.Version, "+", "%2B")
		}
		if c.Name != "private" {
			return false
		}
	default:
		return false
	}
	if c.BOMRef != root || c.Type != "application" || c.Purl != "" || c.Version != "" {
		return false
	}
	for _, nested := range c.Components {
		if !strings.HasPrefix(nested.BOMRef, root+"/") || !validTree(nested, prefix, kind, hidden, depth+1, refs, policy) {
			return false
		}
		for _, p := range nested.Properties {
			if p.Name == "secmon:install-place" && p.Value != place {
				return false
			}
		}
	}
	return true
}

var archiveID = regexp.MustCompile("^java_archives:[0-9a-f]{64}$")
var toolID = regexp.MustCompile("^tools:(npm|pnpm|yarn|bun|composer|pipx|go|cargo)$")
var extraCMS = regexp.MustCompile("^(typo3|drupal|magento|joomla|shopware5|firstspirit)$")

func readerGroup(id, kind string) string {
	switch kind {
	case "container_list":
		if id == "containers" {
			return "containers"
		}
	case "go_binaries", "runtimes":
		if id == kind {
			return "runtimes"
		}
	case "programs":
		if id == kind {
			return "programs"
		}
	case "java_archives":
		if archiveID.MatchString(id) {
			return "runtimes"
		}
	case "tools":
		if toolID.MatchString(id) {
			return "tools"
		}
	}
	return ""
}

// Register slots are local. On the wire each archive is a target, tools
// have one target per ecosystem, and each application owns its manifests.
func attachReaders(l *list, inv *inventory, targets []readers.Target, names *identity.Policy, place readers.Place) (bool, error) {
	byApp := map[string]int{}
	byTarget := map[string]int{}
	for i, a := range l.Applications {
		byApp[a.Key] = i
	}
	for i, t := range inv.Targets {
		byTarget[t.ID] = i
	}
	retry := false
	for _, t := range targets {
		if t.AccessReason == "mount_changed" || t.AccessReason == "mount_skipped" {
			retry = true
			t.Status = "not_collected"
			t.Reason = "mount_skipped"
			t.Components = nil
		}
		target := detect.Target{ID: t.ID, Kind: t.Kind, Status: t.Status, Skipped: t.Skipped}
		if t.Reason != "" {
			target.Reasons = []string{t.Reason}
		}
		groups := map[string][]bom.Component{}
		switch t.Kind {
		case "package_database":
			if place.Slot != identity.Host || t.Slot != identity.Host {
				return false, invalid
			}
			if err := recordDatabase(inv, target, t); err != nil {
				return false, err
			}
			continue
		case "lockfile", "cms_extensions":
			fields := strings.Split(t.ID, ":")
			if len(fields) != 3 {
				return false, invalid
			}
			index, ok := byApp[fields[1]]
			if !ok {
				return false, invalid
			}
			if t.Kind == "cms_extensions" && (fields[2] == cms.WordPress || fields[2] == cms.Shopware) {
				if pos, ok := byTarget[t.ID]; ok {
					existing := &inv.Targets[pos]
					if existing.Status == "not_collected" {
						continue
					}
					existing.Status, existing.Skipped = t.Status, t.Skipped
					if t.Status != "partial" && t.Status != "truncated" || t.Reason != "" {
						existing.Reasons = target.Reasons
					}
					root := &inv.Components[index]
					root.Components = append(root.Components, t.Components...)
					bom.SortComponents(root.Components)
				}
				continue
			}
			if t.Kind == "cms_extensions" && extraCMS.MatchString(fields[2]) {
				if pos, ok := byTarget[t.ID]; ok {
					target.RefPrefix = inv.Targets[pos].RefPrefix
					inv.Targets[pos] = target
					root := &inv.Components[index]
					root.Components = append(root.Components, t.Components...)
					bom.SortComponents(root.Components)
					continue
				}
			}
			if t.Status == "not_collected" && t.Reason == "" || t.Status == "absent" {
				continue
			}
			app := &l.Applications[index]
			root := &inv.Components[index]
			if t.Kind == "cms_extensions" {
				if !extraCMS.MatchString(fields[2]) {
					continue
				}
				target.RefPrefix = root.BOMRef + "/cms/" + fields[2] + "/"
				app.CMS = append(app.CMS, fields[2])
				inv.Targets = append(inv.Targets, target)
				root.Components = append(root.Components, t.Components...)
				bom.SortComponents(root.Components)
				continue
			}
			for _, c := range t.Components {
				format, rest, ok := strings.Cut(c.BOMRef, "/")
				if !ok {
					return false, invalid
				}
				c.BOMRef = root.BOMRef + "/" + format + "/" + rest
				groups[format] = append(groups[format], c)
			}
			if len(groups["pypi"]) > 0 && !slices.Contains(app.Kind, "pypi") {
				app.Kind = append(app.Kind, "pypi")
				id := "lockfile:" + app.Key + ":pypi"
				byTarget[id] = len(inv.Targets)
				inv.Targets = append(inv.Targets, detect.Target{ID: id, Kind: t.Kind, Status: "not_collected", RefPrefix: root.BOMRef + "/pypi/"})
			}
			for _, format := range app.Kind {
				if (t.Family == "pypi") != slices.Contains([]string{"pypi", "poetry", "uv", "pipfile", "requirements"}, format) {
					continue
				}
				pos, ok := byTarget["lockfile:"+app.Key+":"+format]
				if !ok {
					return false, invalid
				}
				previous := &inv.Targets[pos]
				// Preserve the established parser's direct dependency graph.
				if previous.Status != "not_collected" {
					continue
				}
				previous.Status, previous.Reasons, previous.Skipped = t.Status, target.Reasons, t.Skipped
				root.Components = append(root.Components, groups[format]...)
			}
			bom.SortComponents(root.Components)
			continue
		case "java_archives":
			for _, c := range t.Components {
				id, _, _ := strings.Cut(c.BOMRef, "/")
				if !archiveID.MatchString(id) {
					return false, invalid
				}
				groups[id] = append(groups[id], c)
			}
			if place.Slot == identity.Host && t.Slot == identity.Host && t.JavaTrees != nil &&
				!l.Limited && l.Reason == "" && l.CopyFailed == 0 && l.SkippedPersons == 0 && l.SkippedHomes == 0 &&
				t.AccessReason == "" && t.SideFailures == 0 && t.LinksOutside == 0 &&
				(t.Status == "partial" || t.Status == "unsupported") && t.Skipped > 0 &&
				(t.Reason == "" || t.Reason == "identity_unknown") {
				inv.javaRuns = append(inv.javaRuns, javaRun{len(inv.Targets), len(groups), t.JavaTrees})
			}
			if len(groups) == 0 {
				dir := "/"
				if _, app, ok := strings.Cut(t.ID, ":"); ok {
					if t.Status == "not_collected" || t.Status == "absent" {
						continue
					}
					dir = ""
					for _, a := range place.Applications {
						if a.Key == app {
							dir = a.Dir
							break
						}
					}
				}
				key, err := names.Instance("java_search", place.Slot, dir)
				if err != nil {
					return false, invalid
				}
				groups["java_archives:"+string(key)] = nil
			}
		case "tools":
			if t.ID == "tools:cargo" {
				groups[t.ID] = t.Components
				break
			}
			for _, id := range []string{"npm", "pnpm", "yarn", "bun", "composer", "pipx", "go"} {
				groups["tools:"+id] = nil
			}
			for _, c := range t.Components {
				eco, rest, ok := strings.Cut(c.BOMRef, "/")
				if eco == "pypi" {
					eco = "pipx"
				}
				id := "tools:" + eco
				if _, allowed := groups[id]; !ok || !allowed {
					return false, invalid
				}
				c.BOMRef = id + "/" + rest
				for i, kid := range c.Components {
					suffix, ok := strings.CutPrefix(kid.BOMRef, "go_binaries/")
					if !ok || eco != "go" {
						return false, invalid
					}
					c.Components[i].BOMRef = id + "/" + suffix
				}
				groups[id] = append(groups[id], c)
			}
		case "container_list", "runtimes", "go_binaries", "programs":
			groups[t.ID] = t.Components
		default:
			continue
		}
		ids := make([]string, 0, len(groups))
		for id := range groups {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			parts := groups[id]
			if _, duplicate := byTarget[id]; duplicate {
				return false, invalid
			}
			row := target
			row.ID = id
			if t.Kind == "tools" {
				if t.ID == "tools" && t.ToolResults != nil && t.AccessReason == "" && t.Reason == "" {
					local, ok := t.ToolResults[strings.TrimPrefix(id, "tools:")]
					if !ok {
						return false, invalid
					}
					row.Status, row.Skipped = local.Status, local.Skipped
				}
				// An unverified home can contain any personal tool, including Cargo.
				if place.Slot == identity.Host && l.SkippedHomes > 0 && row.Status != "not_collected" {
					if row.Status == "read" || row.Status == "absent" {
						row.Status = "partial"
					}
					row.Skipped += l.SkippedHomes
				}
			}
			if t.Kind != "container_list" {
				row.RefPrefix = id + "/"
			}
			byTarget[id] = len(inv.Targets)
			inv.Targets = append(inv.Targets, row)
			bom.SortComponents(parts)
			inv.Components = append(inv.Components, parts...)
		}
	}
	return retry, nil
}

// Project only the tagged container target fields, including optional display
// names. The local process map and per-copy rows are never serialized.
func containerTarget(t containers.Target) detect.Target {
	x := detect.Target{ID: t.ID, Kind: t.Kind, Status: t.Status, RefPrefix: t.Prefix, Reasons: slices.Clone(t.Reasons), Skipped: t.Skipped, Runtime: t.Runtime, Generation: t.Generation}
	if t.Count != nil {
		count := *t.Count
		x.Count = &count
	}
	if t.Slots != nil {
		slots := make([]detect.ContainerSlot, 0, len(*t.Slots))
		for _, s := range *t.Slots {
			slot := detect.ContainerSlot{Key: string(s.Key), Count: s.Count, Name: s.Name, Image: s.ImageLabel}
			for _, image := range s.Images {
				slot.Images = append(slot.Images, string(image))
			}
			slots = append(slots, slot)
		}
		x.Slots = &slots
	}
	if t.Unassigned != nil {
		gaps := make([]detect.Unassigned, 0, len(*t.Unassigned))
		for _, g := range *t.Unassigned {
			gaps = append(gaps, detect.Unassigned{ImageKey: string(g.Image), Image: g.ImageLabel, Reason: g.Reason, Count: g.Count})
		}
		x.Unassigned = &gaps
	}
	return x
}

var serviceName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._/-]{0,159}$")
var imageName = regexp.MustCompile("^[a-z0-9][a-z0-9._/-]*(:[a-z0-9_][a-z0-9_.-]*)?(@sha256:[0-9a-f]{64})?$")

func allowedDisplay(hidden bool, name, image string) bool {
	if hidden {
		return name == "" && image == ""
	}
	if name != "" && (!serviceName.MatchString(name) || strings.Contains(name, "..") || strings.Contains(name, "//") || strings.HasSuffix(name, "/")) {
		return false
	}
	if image != "" && (len(image) > 200 || !imageName.MatchString(image) || strings.Contains(image, "..") || strings.Contains(image, "//") || strings.HasSuffix(image, "/") || strings.HasPrefix(image, "sha256:")) {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if opaqueName.MatchString(part) {
			return false
		}
	}
	return true
}

func variantPrefix(id string, c bom.Component) string {
	data, _ := json.Marshal(c)
	return id + "/" + bom.Checksum(data) + "/"
}

func normalizeContainer(c *bom.Component) {
	for i, p := range c.Properties {
		if p.Name == "secmon:install-place" {
			c.Properties[i].Value = "container"
		}
	}
	if strings.HasPrefix(c.BOMRef, "programs/") && c.Type == "application" {
		c.Name = "program"
	}
	for i := range c.Components {
		normalizeContainer(&c.Components[i])
	}
}
func bindSlot(c *bom.Component, prefix, key string, count int) {
	c.BOMRef = prefix + c.BOMRef
	c.Properties = append(c.Properties, bom.Property{Name: "secmon:slot-key", Value: key})
	if count != 0 {
		c.Properties = append(c.Properties, bom.Property{Name: "secmon:copy-count", Value: strconv.Itoa(count)})
	}
	for i := range c.Components {
		bindSlot(&c.Components[i], prefix, key, 0)
	}
}

func attachContainers(inv *inventory, report containers.Report) error {
	if report.List.StartedAt != "" {
		started, err := time.Parse(time.RFC3339Nano, report.List.StartedAt)
		if err != nil {
			return invalid
		}
		inv.Source = &ContainerSource{Generation: report.List.Generation, Started: started}
	}
	inv.Targets = append(inv.Targets, containerTarget(report.List))
	for _, t := range report.Unsupported {
		inv.Targets = append(inv.Targets, containerTarget(t))
	}
	for _, t := range report.Slots {
		inv.Targets = append(inv.Targets, containerTarget(t))
		key := strings.TrimPrefix(t.ID, "container:")
		content := report.Contents[identity.SlotKey(key)]
		for _, r := range content.Targets {
			x := detect.Target{ID: r.ID, Kind: r.Kind, Status: r.Status, Skipped: r.Skipped, RefPrefix: r.ID + "/"}
			if x.Status == "read" && t.Status != "read" {
				x.Status = "partial"
			}
			// Mixed copies retain the first reason even when their status
			// becomes partial. Only an invalid RPM target carries a conflict.
			if r.Reason == "conflicting_databases" {
				if r.Slot != identity.SlotKey(key) || r.ID != t.ID+"/packages:rpm" {
					return invalid
				}
				if r.Status == "partial" {
					r.Reason = ""
				}
			}
			if r.Reason != "" {
				x.Reasons = []string{r.Reason}
			}
			inv.Targets = append(inv.Targets, x)
		}
		for _, v := range content.Variants {
			c := v.Component
			// The candidate projection is exclusively for the directly read host.
			if strings.HasSuffix(v.Target, "/packages") {
				c.Properties = slices.DeleteFunc(c.Properties, func(p bom.Property) bool {
					return strings.HasPrefix(p.Name, "secmon:candidate-") || p.Name == "secmon:package-held"
				})
			}
			normalizeContainer(&c)
			bindSlot(&c, variantPrefix(v.Target, c), key, v.Count)
			inv.Components = append(inv.Components, c)
		}
	}
	return nil
}

func checkEnumeration(cfg *config.Config, targets map[string]detect.Target) (map[string]int, bool) {
	slots := map[string]int{}
	list, ok := targets["containers"]
	if !ok {
		return slots, true
	}
	if list.Kind != "container_list" || list.RefPrefix != "" || list.Runtime != "" {
		return nil, false
	}
	if !cfg.Enabled("containers") && (list.Status != "not_collected" || len(list.Reasons) > 0 || list.Skipped != 0 || list.Count != nil) {
		return nil, false
	}
	if list.Count == nil {
		if list.Generation != "" || list.Slots != nil || list.Unassigned != nil || list.Status == "read" {
			return nil, false
		}
	} else {
		if *list.Count < 0 || *list.Count > 65536 || list.Slots == nil || list.Unassigned == nil || !activationPattern.MatchString(list.Generation) || !slices.Contains([]string{"read", "partial", "truncated"}, list.Status) {
			return nil, false
		}
		total := 0
		for _, s := range *list.Slots {
			if !allowedDisplay(cfg.NoNames, s.Name, s.Image) || !digestKey(s.Key) || slots[s.Key] != 0 || s.Count < 1 || s.Count > *list.Count || len(s.Images) < 1 || len(s.Images) > min(s.Count, 10000) {
				return nil, false
			}
			images := map[string]bool{}
			for _, k := range s.Images {
				if !digestKey(k) || images[k] {
					return nil, false
				}
				images[k] = true
			}
			slots[s.Key] = s.Count
			total += s.Count
			root, ok := targets["container:"+s.Key]
			if !ok || root.Kind != "container_slot" || root.Status == "read" && list.Status != "read" {
				return nil, false
			}
		}
		gaps := map[string]bool{}
		for _, g := range *list.Unassigned {
			if !allowedDisplay(cfg.NoNames, "", g.Image) || !digestKey(g.ImageKey) || gaps[g.ImageKey] || g.Count < 1 || g.Count > *list.Count || g.Reason != "identity_unknown" {
				return nil, false
			}
			gaps[g.ImageKey] = true
			total += g.Count
		}
		if total != *list.Count {
			return nil, false
		}
	}
	delete(targets, "containers")
	for id, x := range targets {
		if x.Kind != "container_list" {
			continue
		}
		if !cfg.Enabled("containers") || list.Status == "read" || id != "containers:unsupported:"+x.Runtime || x.Status != "unsupported" || x.Count == nil || *x.Count < 1 || *x.Count > 65536 || x.RefPrefix != "" || x.Generation != "" || x.Slots != nil || x.Unassigned != nil ||
			!slices.Contains([]string{"lxc", "lxd", "nspawn", "docker_rootless", "podman_rootless", "containerd_standalone"}, x.Runtime) {
			return nil, false
		}
		delete(targets, id)
	}
	return slots, true
}

func localGroup(id, kind string) string {
	switch kind {
	case "discovery":
		if id == kind {
			return "os"
		}
	case "os_release":
		if id == "os-release" {
			return "os"
		}
	case "package_database":
		if id == "packages" || id == "packages:apk" || id == "packages:rpm" {
			return "packages"
		}
	case "cms_extensions", "lockfile":
		f := strings.Split(id, ":")
		if len(f) != 3 || !keyPattern.MatchString(f[1]) {
			return ""
		}
		if kind == "cms_extensions" && f[0] == "cms" && (f[2] == "wordpress" || f[2] == "shopware" || extraCMS.MatchString(f[2])) {
			return "cms"
		}
		if kind == "lockfile" && f[0] == "lockfile" {
			for _, p := range readers.LockfilePatterns() {
				if wireKind(p.Kind) == f[2] {
					return "applications"
				}
			}
		}
	default:
		return readerGroup(id, kind)
	}
	return ""
}

func containerBindings(cfg *config.Config, targets map[string]detect.Target, slots map[string]int, trees map[string]detect.Target) bool {
	for id, t := range targets {
		if !strings.HasPrefix(id, "container:") {
			continue
		}
		parent, local, child := strings.Cut(id, "/")
		if slots[parent[10:]] == 0 || t.RefPrefix != id+"/" {
			return false
		}
		if !child {
			if t.Kind != "container_slot" {
				return false
			}
			continue
		}
		group := localGroup(local, t.Kind)
		if group == "" || group == "containers" || !cfg.Enabled(group) && (t.Status != "not_collected" || len(t.Reasons) > 0 || t.Skipped != 0) || t.Status == "read" && targets[parent].Status != "read" {
			return false
		}
		if t.Status == "read" || t.Status == "partial" || t.Status == "truncated" {
			trees[t.RefPrefix] = t
		}
		delete(targets, id)
	}
	for key := range slots {
		delete(targets, "container:"+key)
	}
	return true
}

func targetPrefix(ref string) string {
	first, rest, _ := strings.Cut(ref, "/")
	if strings.HasPrefix(first, "container:") {
		second, _, _ := strings.Cut(rest, "/")
		return first + "/" + second + "/"
	}
	return first + "/"
}

// Check slot and copy count at each boundary, then apply the same family
// validator to the original, unprefixed evidence. Work on a private copy.
func unbind(c *bom.Component, prefix, key string, maxCopies int) bool {
	local, ok := strings.CutPrefix(c.BOMRef, prefix)
	if !ok || len(c.BOMRef) > 2048 {
		return false
	}
	c.BOMRef = local
	slot, count := false, false
	props := make([]bom.Property, 0, len(c.Properties))
	for _, p := range c.Properties {
		switch p.Name {
		case "secmon:slot-key":
			if slot || p.Value != key {
				return false
			}
			slot = true
		case "secmon:copy-count":
			n, err := strconv.Atoi(p.Value)
			if err != nil || count || strconv.Itoa(n) != p.Value || n <= 0 || n > maxCopies {
				return false
			}
			count = true
		case "secmon:install-place":
			if p.Value != "container" {
				return false
			}
			props = append(props, p)
		default:
			props = append(props, p)
		}
	}
	if !slot || count != (maxCopies > 0) {
		return false
	}
	c.Properties = props
	c.Components = slices.Clone(c.Components)
	for i := range c.Components {
		if !unbind(&c.Components[i], prefix, key, 0) {
			return false
		}
	}
	return true
}

var osToken = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,31}$")
var osNames = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,31}( [a-z0-9][a-z0-9_-]{0,31}){0,15}$")
var dbName = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9+._-]{0,254}$")
var dbVersion = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9.+:~_^-]{0,127}$")
var dbPurl = regexp.MustCompile("^pkg:(deb|apk|rpm)/([a-z0-9_-]+/)?([A-Za-z0-9._-]|%2B)+@([A-Za-z0-9.+:~_-]|%5E)+([?]([a-z_]+=([A-Za-z0-9.+:~_-]|%2B|%40|%5E)+)(&[a-z_]+=([A-Za-z0-9.+:~_-]|%2B|%40|%5E)+)*)?$")

func databaseComponent(c bom.Component, id string) bool {
	props, ok := properties(c)
	if !ok || c.Scope != "" || len(c.Components) != 0 {
		return false
	}
	if id == "os-release" {
		if c.Type != "operating-system" || c.Purl != "" || c.BOMRef != "os" || !osToken.MatchString(c.Name) || len(c.Version) > 32 || !release.MatchString(c.Version) {
			return false
		}
		for k, v := range props {
			switch k {
			case "secmon:version-codename", "secmon:ubuntu-codename":
				if !osToken.MatchString(v) {
					return false
				}
			case "secmon:id-like":
				if !osNames.MatchString(v) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	eco := "deb"
	if id != "packages" {
		eco = strings.TrimPrefix(id, "packages:")
	}
	if c.Type != "library" || !dbVersion.MatchString(c.Version) || c.BOMRef != c.Purl || !strings.HasPrefix(c.Purl, "pkg:"+eco+"/") || !dbPurl.MatchString(c.Purl) {
		return false
	}
	if id == "packages:apk" && strings.HasPrefix(c.Name, ".") {
		// The package name is inventory, never evidence of a repository.
		if !apk.ValidVirtualCoordinate(c.Name, c.Version, c.Purl) || len(props) != 1 || props[detect.PropPackageOrigin] != "unknown" {
			return false
		}
	} else if !dbName.MatchString(c.Name) {
		return false
	}
	coordinate, query, _ := strings.Cut(c.Purl, "?")
	_, name := filepath.Split(coordinate)
	version := c.Version
	if eco == "rpm" {
		version = strings.ReplaceAll(version, "^", "%5E")
	} else if strings.Contains(version, "^") || strings.Contains(c.Purl, "%5E") {
		return false
	}
	if len(c.Purl) > bom.MaxPurl || name != strings.ReplaceAll(c.Name, "+", "%2B")+"@"+version {
		return false
	}
	if query != "" {
		seen := map[string]bool{}
		for _, field := range strings.Split(query, "&") {
			k, _, _ := strings.Cut(field, "=")
			if seen[k] || !slices.Contains([]string{"arch", "distro", "upstream", "epoch"}, k) {
				return false
			}
			seen[k] = true
		}
	}
	for k, v := range props {
		switch k {
		case "secmon:rpm-vendor":
			if eco != "rpm" || !header.PublicVendor(v) {
				return false
			}
		case "secmon:rpm-key-id":
			if eco != "rpm" || !rpmKey.MatchString(v) {
				return false
			}
		case detect.PropPackageOrigin:
			if !slices.Contains([]string{"unknown", "upstream", "distro"}, v) {
				return false
			}
		case detect.PropOriginEvidence:
			if !slices.Contains([]string{"image_package_db", "exact_version", "package_candidate"}, v) {
				return false
			}
		case detect.PropOriginRepository, detect.PropPackageState:
			if !dbName.MatchString(v) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
func validVariant(c bom.Component, t detect.Target, slots map[string]int, refs map[string]bool, policy *identity.Policy) bool {
	root, id, _ := strings.Cut(t.ID, "/")
	key := strings.TrimPrefix(root, "container:")
	hash, _, ok := strings.Cut(strings.TrimPrefix(c.BOMRef, t.RefPrefix), "/")
	if !ok || !digestKey(hash) || refs[c.BOMRef] {
		return false
	}
	refs[c.BOMRef] = true
	prefix := t.RefPrefix + hash + "/"
	if !unbind(&c, prefix, key, slots[key]) || variantPrefix(t.ID, c) != prefix {
		return false
	}
	switch t.Kind {
	case "os_release", "package_database":
		return databaseComponent(c, id)
	case "cms_extensions", "lockfile":
		f := strings.Split(id, ":")
		base := "app:" + f[1] + "/"
		if t.Kind == "cms_extensions" {
			base += "cms/"
		}
		return validChild(c, f[2], base+f[2]+"/", map[string]bool{}, true, policy.NoNames())
	case "discovery":
		return false
	default:
		return validTree(c, id+"/", t.Kind, policy.NoNames(), 1, map[string]bool{}, policy)
	}
}
