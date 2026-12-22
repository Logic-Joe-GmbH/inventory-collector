package readers

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/programs"
)

type root interface {
	fsaccess.FS
	Stats() fsaccess.Stats
	Close() error
}

// match never interpolates a home, application or executable into a glob.
// For a link, fsaccess calls allow again on each final name and the destination.
func match(pattern, p string, place Place) bool {
	switch {
	case pattern == "@program":
		return slices.ContainsFunc(place.Programs, func(prog Program) bool { return prog.Path == p || prog.Resolved == p })
	case strings.HasPrefix(pattern, "@app"):
		return relativeMatch(place.application.Dir, pattern[4:], p)
	case strings.HasPrefix(pattern, "@home/"):
		for _, home := range place.Homes {
			if relativeMatch(home, pattern[5:], p) {
				return true
			}
		}
		return false
	}
	ok, _ := path.Match(pattern, p)
	return ok
}

func relativeMatch(base, pattern, p string) bool {
	if base == "" || base == "/" || !path.IsAbs(base) || path.Clean(base) != base {
		return false
	}
	if pattern == "" {
		return base == p
	}
	return strings.HasPrefix(p, base+"/") && match(pattern, p[len(base):], Place{})
}

type view struct {
	fs            fsaccess.FS
	lease         *lease
	spec          contract.Spec
	place         Place
	listed        map[string]bool
	derived       string
	linksOutside  int
	linkReason    string
	probes        map[string]Program
	probing       bool
	filteredDirs  uint8
	invalidDirs   uint8
	filteredUnits int
	unitDirs      [][2]uint64
	primary       bool
	partial       int
	checksumSkips int
	invalid       int
	listing       bool
	side          bool
	failed        bool
	closeErr      error
	reason        string
	skipped       int
	sideFailures  int
}

func (v *view) allow(p string) bool {
	if v.reason != "" || !v.lease.Active() || !path.IsAbs(p) || p == "/" || path.Clean(p) != p {
		return false
	}
	for part := range strings.SplitSeq(p, "/") {
		if fsaccess.DeniedDirectory(part) {
			return false
		}
	}
	if !v.listing && fsaccess.DeniedName(p, true) {
		return false
	}
	if v.probing {
		return true
	}
	if v.derived != "" && v.spec.Family == "gobin" && !v.listing && !v.side && path.Base(path.Dir(v.derived)) == "bin" {
		return true
	}
	patterns := v.spec.Files
	switch {
	case v.side && v.listing:
		patterns = v.spec.SideDirs
	case v.side:
		patterns = v.spec.SideFiles
	case v.listing:
		patterns = v.spec.Dirs
	}
	if v.derived != "" && v.spec.Family != "java" && p != v.derived {
		for _, pattern := range patterns {
			if strings.HasPrefix(pattern, "@app/") && match(pattern, v.derived, v.place) &&
				strings.ContainsAny(path.Base(pattern), "*?[") {
				want, got := v.derived, p
				if !v.listing {
					want, got = path.Dir(want), path.Dir(got)
				}
				if path.Base(want) != path.Base(got) {
					return false
				}
			}
		}
	}
	for _, pattern := range patterns {
		if v.spec.Family == "java" && v.place.application.Dir != "" && !strings.HasPrefix(pattern, "@app") {
			continue
		}
		if match(pattern, p, v.place) {
			return true
		}
		if v.derived != "" && strings.HasPrefix(pattern, "@app/") && match(pattern, v.derived, v.place) &&
			strings.HasPrefix(p, v.place.application.Dir+"/") {
			if ok, _ := path.Match(path.Base(pattern), path.Base(p)); ok {
				return true
			}
		}
	}
	return false
}

// A final symlink and its destination must remain in the same class.
func (v *view) begin(p string, listing bool) error {
	v.derived = ""
	v.listing, v.side = listing, false
	if !v.allow(p) {
		v.side = true
		if !v.allow(p) {
			v.side = false
			if !v.lease.Active() {
				return contract.ErrBudget
			}
			// Find already counts a denied executable. A malformed request
			// or a revoked view is still a failure of the search.
			if v.probing && v.reason == "" && path.IsAbs(p) && p != "/" && path.Clean(p) == p {
				return contract.ErrDenied
			}
			return v.record(contract.ErrDenied)
		}
	}
	// Only extend resolution after authorising the original request.
	for q := p; q != "/"; q = path.Dir(q) {
		if v.listed[q] {
			v.derived = p
			break
		}
	}
	l := v.lease
	if l.yield != nil && (p == "/var/lib/dpkg/status.d" || strings.HasPrefix(p, "/var/lib/dpkg/status.d/")) {
		resume := make(chan struct{})
		select {
		case l.yield <- resume:
			l.yield = nil
		case <-l.ctx.Done():
			return contract.ErrBudget
		}
		select {
		case <-resume:
		case <-l.ctx.Done():
			return contract.ErrBudget
		}
	}
	if !v.lease.opening() {
		return contract.ErrBudget
	}
	return nil
}

func (v *view) failure(err error, closing bool) {
	v.failed = true
	if closing {
		v.closeErr = err
	}
	switch {
	case errors.Is(err, fsaccess.ErrMountChanged):
		v.reason = "mount_changed"
	case v.reason == "mount_changed":
	case errors.Is(err, fsaccess.ErrDescriptors):
		v.reason = "descriptor_limit"
	case v.reason == "descriptor_limit":
	case errors.Is(err, fsaccess.ErrChanged):
		v.reason = "path_changed"
	case closing:
		v.reason = "close_failed"
	case errors.Is(err, fsaccess.ErrMountSkipped):
		v.reason = "mount_skipped"
	case errors.Is(err, fsaccess.ErrWrongRoot):
		v.reason = "wrong_root"
	case errors.Is(err, fsaccess.ErrEmptyRoot):
		v.reason = "empty_root"
	}
}

func (v *view) record(err error) error {
	var extra *fsaccess.Truncated
	switch {
	case err == nil:
		return nil
	case errors.Is(err, contract.ErrMasked):
		return contract.ErrMasked
	case errors.Is(err, fs.ErrNotExist):
		return contract.ErrNotExist
	case errors.Is(err, fsaccess.ErrMountChanged), errors.Is(err, fsaccess.ErrChanged), errors.Is(err, fsaccess.ErrDescriptors):
		v.failure(err, false)
	case v.side:
		v.sideFailures++
	case errors.As(err, &extra):
		v.skipped += max(1, extra.Count)
	default:
		v.failure(err, false)
	}
	switch {
	case errors.Is(err, contract.ErrTooLarge):
		return err
	case errors.Is(err, contract.ErrDenied):
		return contract.ErrDenied
	case errors.Is(err, contract.ErrBudget):
		return contract.ErrBudget
	}
	return contract.ErrUnreadable
}

func (v *view) Stat(p string) (fsaccess.Info, error) {
	if err := v.begin(p, false); err != nil {
		return fsaccess.Info{}, err
	}
	info, err := v.fs.Stat(p)
	return info, v.openError(p, err)
}

func (v *view) openError(p string, err error) error {
	if v.derived != "" && v.spec.Family == "runtimes" && errors.Is(err, fsaccess.ErrNotDirectory) {
		return contract.ErrNotExist
	}
	if errors.Is(err, fsaccess.ErrListedLink) {
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, fsaccess.ErrLinks):
			return contract.ErrNotExist
		case errors.Is(err, fsaccess.ErrMasked), errors.Is(err, fsaccess.ErrChanged),
			errors.Is(err, fsaccess.ErrMountChanged), errors.Is(err, fsaccess.ErrDescriptors):
			return v.record(err)
		case errors.Is(err, fsaccess.ErrDenied):
			v.linksOutside++
		case errors.Is(err, fsaccess.ErrMountSkipped):
			v.linkReason = "mount_skipped"
		}
		v.partial++
		return contract.ErrUnreadable
	}
	// Python and pipx list site-packages, then request the fixed child
	// METADATA. Only a bare hard-link rejection of that authorized path
	// counts like a listed file. No retry through another name.
	if err == fsaccess.ErrHardlink && !v.side && !v.listing && v.derived == p &&
		(v.spec.Family == "pypi" || v.spec.Family == "tools") &&
		strings.HasSuffix(p, ".dist-info/METADATA") && v.listed[path.Dir(p)] {
		v.partial++
		return contract.ErrUnreadable
	}
	if !v.side && v.listed[p] && (errors.Is(err, fsaccess.ErrHardlink) || errors.Is(err, fsaccess.ErrNotRegular)) {
		v.partial++
		return contract.ErrUnreadable
	}
	// An ErrTooLarge from fsaccess may describe a path walk. Only the reader's own
	// size limit is a per-file truncation.
	return v.record(err)
}

// /lib may alias /usr/lib. Only deduplicate anonymous gaps from complete
// listings. One bit per directory in each mask lets a later listing reveal
// a different kind of gap. Without proof the zero bit never suppresses one.
func (v *view) countUnitGaps(filtered, invalid int, id [2]uint64) error {
	var bit uint8
	if id[0] != 0 && id[1] != 0 {
		if v.unitDirs == nil {
			limit := len(programs.Slot().Dirs)
			if !v.lease.Reserve(int64(limit) * 16) {
				return contract.ErrBudget
			}
			v.unitDirs = make([][2]uint64, 0, limit)
		}
		i := slices.Index(v.unitDirs, id)
		if i < 0 && len(v.unitDirs) < cap(v.unitDirs) {
			i = len(v.unitDirs)
			v.unitDirs = append(v.unitDirs, id)
		}
		if i >= 0 {
			bit = 1 << i
		}
	}
	if filtered > 0 && v.filteredDirs&bit == 0 {
		v.filteredUnits += filtered
		v.filteredDirs |= bit
	}
	if invalid > 0 && v.invalidDirs&bit == 0 {
		v.invalid += invalid
		v.invalidDirs |= bit
	}
	return nil
}

func (v *view) ReadDir(p string) ([]string, error) {
	if err := v.begin(p, true); err != nil {
		return nil, err
	}
	before := v.fs.(root).Stats()
	names, err := v.fs.ReadDir(p)
	defer func() { v.derived = "" }()
	// pipx keeps ordinary files beside its environments. A verified file
	// cannot contain lib. A vanished directory or a link is not that proof.
	if v.spec.Family == "tools" && v.listed[path.Dir(p)] && path.Base(p) == "lib" &&
		strings.HasSuffix(path.Dir(path.Dir(p)), "/pipx/venvs") &&
		errors.Is(err, fsaccess.ErrNotDirectory) && !errors.Is(err, fsaccess.ErrListedLink) {
		return nil, nil
	}
	after := v.fs.(root).Stats()
	units := v.probes != nil && v.spec.Family == "programs" && !v.side && slices.Contains(programs.Slot().Dirs, p)
	invalid := int(after.InvalidNames - before.InvalidNames)
	if !units && invalid > 0 {
		if v.side && err == nil {
			err = &fsaccess.Truncated{Count: invalid}
		} else if !v.side {
			v.invalid += invalid
		}
	}
	if err == nil && !v.side {
		v.primary = true
	}
	gaps := 0
	filtered := names[:0]
	for _, name := range names {
		if fsaccess.DeniedDirectory(name) {
			continue
		}
		if fsaccess.DeniedName(path.Join(p, name), true) {
			// A directory such as secretstorage-*.dist-info can match
			// file globs. Never offer it as a file.
			q := path.Join(p, name)
			v.listing = false
			metadata := strings.HasSuffix(name, ".dist-info") && v.allow(path.Join(q, "METADATA"))
			v.listing = true
			if !metadata {
				if units && (strings.HasSuffix(name, ".service") || strings.HasSuffix(name, ".service.d") || name == "service.d") {
					gaps++
				}
				continue
			}
		}
		filtered = append(filtered, name)
	}
	if units {
		clear(names[len(filtered):])
		if gaps > 0 || invalid > 0 {
			var id [2]uint64
			if err == nil {
				id = after.DirectorySince(before)
			}
			if countErr := v.countUnitGaps(gaps, invalid, id); countErr != nil {
				return nil, countErr
			}
		}
	}
	names = filtered
	// Account for retained entries until the reader returns. fsaccess bounds
	// each individual list before handing it to this layer.
	size := int64(cap(names)) * 16
	for _, name := range names {
		size += int64(len(name)) + int64(len(p)) + 64
	}
	if !v.lease.Reserve(size) {
		return nil, contract.ErrBudget
	}
	if v.listed == nil {
		v.listed = make(map[string]bool)
	}
	for _, name := range names {
		v.listed[path.Join(p, name)] = true
	}
	return names, v.openError(p, err)
}

func (v *view) WithFile(p string, limits contract.Limits, read func(contract.File) error) (err error) {
	if limits.Checksum && v.lease.ChecksumRemaining() == 0 {
		v.checksumSkips++
		return contract.ErrBudget
	}
	if limits.Read < 0 || !v.lease.Reserve(limits.Memory) {
		v.lease.stop()
		return contract.ErrBudget
	}
	defer v.lease.Release(limits.Memory)
	// Find may resolve any non-denied executable, without admitting even
	// one byte. Revoke the broader lookup before entering the callback.
	probe := v.probes != nil && v.spec.Family == "programs" && limits == (contract.Limits{})
	v.probing = probe
	if err := v.begin(p, false); err != nil {
		v.probing = false
		return err
	}
	f, err := v.fs.Open(p)
	v.probing = false
	if err != nil {
		// A denial after authorizing the fixed classic core proves only
		// that it could not be read. It does not prove an external link.
		if err == fsaccess.ErrDenied && v.spec.Family == "typo3" && !probe && !v.side && v.derived == "" &&
			v.place.application.Dir != "" && p == v.place.application.Dir+"/typo3/sysext/core/ext_emconf.php" {
			v.partial++
			if v.linkReason == "" {
				v.linkReason = "core_unreadable"
			}
			return contract.ErrDenied
		}
		if probe {
			// Only bare errors from resolving one ExecStart target qualify.
			// Never hide a second failure behind a joined or wrapped error.
			switch err {
			case contract.ErrDenied, contract.ErrNotExist, contract.ErrMasked:
				return err
			case fsaccess.ErrLinks, fsaccess.ErrNotRegular:
				return contract.ErrUnreadable
			default:
				v.failure(err, false)
				return contract.ErrUnreadable
			}
		}
		return v.openError(p, err)
	}
	side, count := v.side, v.sideFailures
	var verified Program
	defer func() {
		v.side = side
		if closeErr := f.Close(); closeErr != nil {
			v.failure(closeErr, true)
			err = contract.ErrUnreadable
		} else if err == nil && !side {
			v.primary = true
			if probe {
				v.probes[p] = verified
			}
		}
	}()
	file, ok := f.(fsaccess.File)
	if !ok {
		return v.record(fsaccess.ErrUnreadable)
	}
	if v.spec.Family == "gobin" && file.Resolved() != p && (!file.Info().Mode.IsRegular() || file.Info().Mode&0111 == 0) {
		return contract.ErrNotExist
	}
	if probe {
		info := file.Info()
		verified = Program{Path: p, Resolved: file.Resolved(), Device: info.Dev, Inode: info.Ino}
	}
	m := &meteredFile{file: file, view: v, limits: limits, side: side}
	if limits.Checksum {
		size := file.Info().Size
		if size < 0 || size > limits.Read {
			v.skipped++
			return contract.ErrTooLarge
		}
		if !v.lease.checksum(size) {
			v.checksumSkips++
			return contract.ErrBudget
		}
		m.limits.Read = size
	}
	defer func() { m.closed = true }()
	err = read(m)
	v.side = side
	if !v.lease.Active() {
		return contract.ErrBudget
	}
	if side && v.sideFailures != count && err != nil {
		return err
	}
	if limits.Checksum {
		info, check := v.Stat(p)
		v.side = side
		if check != nil {
			v.failure(check, false)
			return contract.ErrUnreadable
		}
		if info.Size > file.Info().Size || m.tooLarge {
			v.skipped++
			return contract.ErrTooLarge
		}
		if info.Size != file.Info().Size || info.Dev != file.Info().Dev || info.Ino != file.Info().Ino {
			v.failure(fsaccess.ErrChanged, false)
			return contract.ErrUnreadable
		}
	}
	if m.tooLarge || errors.Is(err, contract.ErrTooLarge) {
		if !side && v.listed[p] {
			v.skipped++
			return contract.ErrTooLarge
		}
		err = contract.ErrTooLarge
	}
	return v.record(err)
}

// Never expose the underlying descriptor through embedding or a type assertion.
type meteredFile struct {
	file     fsaccess.File
	view     *view
	limits   contract.Limits
	side     bool
	closed   bool
	tooLarge bool
}

func (m *meteredFile) ReadAll(max int64) ([]byte, error) {
	if m.closed || max < 0 || max > m.limits.Memory {
		m.view.lease.stop()
		return nil, contract.ErrBudget
	}
	size := m.Info().Size
	if size < 0 || size > max || size > m.limits.Read {
		m.tooLarge = true
		return nil, contract.ErrTooLarge
	}
	m.limits.Memory -= size
	b := make([]byte, size)
	if _, err := io.ReadFull(m, b); err != nil {
		return nil, err
	}
	return b, nil
}

func (m *meteredFile) Info() fsaccess.Info { return m.file.Info() }
func (m *meteredFile) Resolved() string    { return m.file.Resolved() }

func (m *meteredFile) Read(b []byte) (int, error) {
	return m.read(b, m.file.Read)
}

func (m *meteredFile) ReadAt(b []byte, off int64) (int, error) {
	return m.read(b, func(dst []byte) (int, error) { return m.file.ReadAt(dst, off) })
}

func (m *meteredFile) read(b []byte, read func([]byte) (int, error)) (int, error) {
	l := m.view.lease
	if m.closed || !l.Active() {
		return 0, contract.ErrBudget
	}
	want := int(min(int64(len(b)), m.limits.Read))
	if want == 0 && len(b) != 0 {
		if m.limits.Checksum {
			return 0, io.EOF
		}
		m.tooLarge = true
		return 0, contract.ErrTooLarge
	}
	size := want
	if !m.limits.Checksum {
		size = l.claim(want)
	}
	if len(b) == 0 {
		return 0, nil
	}
	if size == 0 {
		return 0, contract.ErrBudget
	}
	n, err := read(b[:size])
	if !m.limits.Checksum {
		l.refund(size - n)
	}
	m.limits.Read -= int64(n)
	if err != nil && err != io.EOF {
		m.view.side = m.side
		err = m.view.record(err)
	}
	if size < want && n == size {
		l.stop()
		return n, contract.ErrBudget
	}
	if n == want && want < len(b) && err == nil {
		if m.limits.Checksum {
			return n, io.EOF
		}
		m.tooLarge = true
		return n, contract.ErrTooLarge
	}
	return n, err
}

func (v *view) ReadProc(pid int, name string, limit int64) ([]byte, error) {
	v.side = false
	allowed := false
	switch v.spec.Family {
	case "processes":
		allowed = slices.Contains([]string{"stat", "status", "cgroup"}, name)
	case "containers":
		allowed = slices.Contains([]string{"stat", "status", "cgroup", "mountinfo"}, name)
	case "resources":
		allowed = pid == 1 && name == "mountinfo"
	case "ports":
		allowed = (pid == 1 || slices.Contains(v.place.NetworkPIDs, pid)) &&
			slices.Contains([]string{"net/tcp", "net/tcp6", "net/udp", "net/udp6"}, name)
	}
	if v.reason != "" || !allowed || pid < 1 || limit < 1 || limit > 16<<20 {
		return nil, v.record(fsaccess.ErrDenied)
	}
	return v.buffer(limit, func() ([]byte, error) {
		data, err := (fsaccess.Policy{}).ReadProc(pid, name, limit)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil, contract.ErrNotExist
		case errors.Is(err, fsaccess.ErrTooLarge):
			v.partial++
			return nil, contract.ErrTooLarge
		case err == nil:
			v.primary = true
		}
		return data, v.record(err)
	})
}

// Both bounded sources look one byte ahead. A successful result stays
// reserved until Release or lease expiry. Failed proc reads retain no data.
func (v *view) buffer(limit int64, read func() ([]byte, error)) ([]byte, error) {
	if !v.lease.Reserve(limit + 1) {
		return nil, contract.ErrBudget
	}
	size := v.lease.claim(int(limit) + 1)
	if size != int(limit)+1 || !v.lease.opening() {
		v.lease.refund(size)
		v.lease.Release(limit + 1)
		v.lease.stop()
		return nil, contract.ErrBudget
	}
	data, err := read()
	if err != nil {
		if v.place.Slot == identity.Host {
			// A full table plus the lookahead was actually read.
			if !errors.Is(err, contract.ErrTooLarge) {
				v.lease.refund(size)
			}
			v.lease.Release(limit + 1)
		}
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, contract.ErrTooLarge
	}
	v.lease.refund(size - len(data))
	v.lease.Release(limit + 1 - int64(len(data)))
	return data, nil
}
