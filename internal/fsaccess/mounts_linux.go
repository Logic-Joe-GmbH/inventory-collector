package fsaccess

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// No input text or host path in errors. Missing ordinary components and
// departed processes can return os.ErrNotExist.
var (
	ErrMountSkipped = errors.New("mount_skipped")
	ErrMountChanged = errors.New("mount_changed")
	ErrWrongRoot    = errors.New("wrong_root")
	ErrEmptyRoot    = errors.New("empty_root")
	ErrChanged      = errors.New("path_changed")
	ErrEscape       = errors.New("link_escape")
	ErrLinks        = errors.New("too_many_links")
	ErrUnreadable   = errors.New("unreadable")
	ErrDescriptors  = errors.New("descriptor_limit")
	ErrHardlink     = errors.New("multiple_links")
)

const (
	maxTable     = 4 << 20
	maxPath      = 4095
	maxNameBytes = 255
	maxSteps     = 256
)

func validText(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

func validName(s string) bool {
	return s != "" && s != "." && s != ".." && len(s) <= maxNameBytes && !strings.Contains(s, "/") && validText(s)
}

func validPath(s string) bool {
	if !path.IsAbs(s) || len(s) > maxPath || path.Clean(s) != s || !validText(s) {
		return false
	}
	for part := range strings.SplitSeq(s, "/") {
		if len(part) > maxNameBytes {
			return false
		}
	}
	return true
}

func readProc(pid int, name string, limit int64) ([]byte, error) {
	return Policy{}.ReadProc(pid, name, limit)
}

// ReadProc applies the walk's trace to the allowed per-process files.
// fdinfo is private to verification of our own open descriptors.
func (p Policy) ReadProc(pid int, name string, limit int64) ([]byte, error) {
	return p.readProc(pid, name, limit, readKernel)
}

func (p Policy) readProc(pid int, name string, limit int64, read func(string, int64) ([]byte, error)) ([]byte, error) {
	file := "/proc/" + strconv.Itoa(pid) + "/" + name
	if pid > 0 {
		switch name {
		case "stat", "status", "cgroup", "mountinfo", "net/tcp", "net/tcp6", "net/udp", "net/udp6":
			p.trace("proc", file)
			return read(file, limit)
		}
	}
	p.trace("deny", file)
	return nil, ErrDenied
}

const MountRootLimit = 256 << 10

// MountPrefix returns the bytes actually read (including read-ahead for
// accounting) and the root line within them. Only the line is projected.
func (p Policy) MountPrefix(pid int) ([]byte, []byte, error) {
	if pid < 1 || pid > 1<<31-1 {
		return nil, nil, ErrDenied
	}
	file := "/proc/" + strconv.Itoa(pid) + "/mountinfo"
	p.trace("proc", file)
	f, err := (OS{}).Open(file)
	if err != nil {
		return nil, nil, kernelError(err)
	}
	return mountPrefix(f)
}

func mountPrefix(f io.ReadCloser) (data, root []byte, err error) {
	defer func() {
		if f.Close() != nil {
			data, root, err = nil, nil, ErrUnreadable
		}
	}()
	data = make([]byte, 0, MountRootLimit)
	start, scan := 0, 0
	for len(data) < cap(data) {
		n, e := f.Read(data[len(data):min(len(data)+4096, cap(data))])
		if e != nil && e != io.EOF {
			return nil, nil, kernelError(e)
		}
		data = data[:len(data)+n]
		for {
			i := bytes.IndexByte(data[scan:], '\n')
			if i < 0 {
				scan = len(data)
				break
			}
			scan += i + 1
			line := data[start:scan]
			fields := bytes.SplitN(line, []byte(" "), 6)
			if len(fields) == 6 && bytes.Equal(fields[4], []byte("/")) {
				return data, line, nil
			}
			start = scan
		}
		if e == io.EOF || n == 0 {
			break
		}
	}
	// No root within the bound. The caller still accounts for the bytes.
	return data, nil, nil
}

func readKernel(file string, limit int64) ([]byte, error) {
	if limit < 1 || limit > 16<<20 {
		return nil, ErrTooLarge
	}
	data, err := ReadLimited(OS{}, file, limit)
	if err != nil {
		return nil, kernelError(err)
	}
	return data, nil
}

func kernelError(err error) error {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
		return os.ErrNotExist
	}
	if errors.Is(err, ErrTooLarge) {
		return ErrTooLarge
	}
	return accessError(err)
}

func descriptorMount(f *os.File) (uint64, error) {
	data, err := readKernel("/proc/self/fdinfo/"+strconv.FormatUint(uint64(f.Fd()), 10), 4096)
	if err == ErrDescriptors {
		return 0, err
	}
	if err != nil {
		return 0, ErrUnreadable
	}
	var id uint64
	for line := range strings.SplitSeq(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			if id != 0 {
				return 0, ErrUnreadable
			}
			id, err = strconv.ParseUint(strings.TrimSpace(value), 10, 64)
			if err != nil || id == 0 {
				return 0, ErrUnreadable
			}
		}
	}
	if id == 0 {
		return 0, ErrUnreadable
	}
	return id, nil
}

// Mount contains local metadata only. ID is scoped to one table, never an
// identity across namespaces or over time. Options and sources remain private.
type Mount struct {
	ID                uint64
	Device            uint64
	Root, Point, Type string
}

type table struct {
	raw    []byte
	points map[string]Mount
	rows   map[uint64]mountRow
}

// Preserve individual rows of stacked mounts, including parent, propagation,
// source, read-only flags and options, even though no stack can be opened.
type mountRow struct {
	point, line string
}

func mountPath(s string) string {
	// Reject control characters even in their escaped representation.
	if !strings.Contains(s, "\\") {
		return s
	}
	out := make([]byte, 0, len(s))
	for len(s) > 0 {
		before, after, found := strings.Cut(s, "\\")
		out = append(out, before...)
		if !found {
			break
		}
		switch {
		case strings.HasPrefix(after, "040"):
			out = append(out, ' ')
		case strings.HasPrefix(after, "134"):
			out = append(out, '\\')
		default:
			return ""
		}
		s = after[3:]
	}
	return string(out)
}

// MountPaths decodes the path fields from mountinfo. An empty point cannot
// be reached by an accepted path. An empty root blocks its entire subtree,
// including any otherwise usable mounts beneath it (e.g. pinned namespaces).
func MountPaths(rawRoot, rawPoint string) (root, point string) {
	root, point = mountPath(rawRoot), mountPath(rawPoint)
	if !validPath(point) {
		return "", ""
	}
	if !validPath(root) {
		return "", point
	}
	return root, point
}

func number(s string) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, 32)
	return n, err == nil && strconv.FormatUint(n, 10) == s
}

func parseTable(data []byte) (table, error) {
	if len(data) > maxTable || len(data) == 0 || data[len(data)-1] != '\n' {
		return table{}, ErrMountSkipped
	}
	t := table{raw: data, points: make(map[string]Mount)}
	t.rows = make(map[uint64]mountRow)
	for line := range strings.SplitSeq(string(data[:len(data)-1]), "\n") {
		if len(line) > 65536 || len(t.rows) >= 16384 {
			return table{}, ErrMountSkipped
		}
		left, right, ok := strings.Cut(line, " - ")
		a, b := strings.Split(left, " "), strings.Split(right, " ")
		if !ok || len(a) < 6 || len(b) != 3 || b[0] == "" || b[1] == "" || b[2] == "" || a[5] == "" {
			return table{}, ErrMountSkipped
		}
		id, iok := number(a[0])
		_, pok := number(a[1])
		major, minor, _ := strings.Cut(a[2], ":")
		ma, mok := number(major)
		mi, nok := number(minor)
		root, point := MountPaths(a[3], a[4])
		_, duplicate := t.rows[id]
		if !iok || id == 0 || duplicate || !pok || !mok || !nok || ma > 4095 || mi > 0xfffff ||
			a[3] == "" || a[4] == "" || !validText(b[0]) {
			return table{}, ErrMountSkipped
		}
		t.rows[id] = mountRow{point, line}
		if point == "" {
			continue
		}
		// Linux dev_t as reported by fstat.
		dev := ma<<8 | mi&255 | (mi&^255)<<12
		m := Mount{id, dev, root, point, b[0]}
		if root == "" {
			m = Mount{Point: point, Type: b[0]}
		}
		if _, stacked := t.points[point]; stacked {
			// Never look through a stacked mount, even on a different device.
			m = Mount{Point: point}
		}
		t.points[point] = m
	}
	if t.points["/"].ID == 0 {
		return table{}, ErrWrongRoot
	}
	return t, nil
}

func (t table) at(p string) Mount {
	var selected Mount
	for {
		if m, ok := t.points[p]; ok {
			if m.ID == 0 {
				return m
			}
			if selected.ID == 0 {
				selected = m
			}
		}
		if p == "/" {
			return selected
		}
		p = path.Dir(p)
	}
}

func below(p, base string) bool {
	return base == "/" || p == base || strings.HasPrefix(p, base+"/")
}

func (m Mount) location(p string) string {
	return path.Join(m.Root, strings.TrimPrefix(p, m.Point))
}

func (m Mount) sameFS(other Mount) bool {
	return m.ID != 0 && other.ID != 0 && m.Type == other.Type && m.Device == other.Device
}

// Paths are physical host locations. In the process namespace the entire
// tree belongs to the container. A host reader tracks the paths it uses.
type snapshot struct {
	scopes              map[[32]byte]struct{}
	dense               *scopeFilter
	all                 bool
	stats               Stats
	host, self, process table
	load                func(int) ([]byte, error)
	pid                 int
}

func liveTable(pid int) ([]byte, error) {
	if pid == 0 {
		return readKernel("/proc/self/mountinfo", maxTable)
	}
	return readProc(pid, "mountinfo", maxTable)
}

// Large walks use a fixed 512 KiB Bloom filter (eight 22-bit indices).
// A collision can only reject an unrelated change. Never delete a bit:
// every previously used location must remain protected through Close.
type scopeFilter [1 << 16]uint64

func (f *scopeFilter) probe(sum [32]byte, insert bool) bool {
	for i := 0; i < len(sum); i += 4 {
		n := binary.LittleEndian.Uint32(sum[i:])
		word := &f[(n>>6)&(uint32(len(f))-1)]
		mask := uint64(1) << (n & 63)
		if insert {
			*word |= mask
		} else if *word&mask == 0 {
			return false
		}
	}
	return true
}

func (s *snapshot) remember(sum [32]byte) {
	if s.dense == nil {
		if s.scopes == nil {
			s.scopes = make(map[[32]byte]struct{})
		}
		if len(s.scopes) < 4096 {
			s.scopes[sum] = struct{}{}
			return
		}
		s.dense = new(scopeFilter)
		for prev := range s.scopes {
			s.dense.probe(prev, true)
		}
		s.scopes = nil
	}
	s.dense.probe(sum, true)
}

// Chain the parent digest, byte length and component. Each path byte is
// hashed once, even when recording every ancestor. Only digests persist.
func (s *snapshot) scopeDigest(p string, insert bool) ([sha256.Size]byte, bool) {
	var sum [sha256.Size]byte
	var input [sha256.Size + 1 + maxNameBytes]byte
	for part := range strings.SplitSeq(strings.TrimPrefix(p, "/"), "/") {
		if len(part) > maxNameBytes {
			return sum, false
		}
		copy(input[:], sum[:])
		input[sha256.Size] = byte(len(part))
		n := copy(input[sha256.Size+1:], part)
		sum = sha256.Sum256(input[:sha256.Size+1+n])
		if insert {
			s.remember(sum)
		}
	}
	return sum, true
}

func (s *snapshot) track(p string) {
	if s.all || p == "/" {
		return
	}
	if _, ok := s.scopeDigest(p, true); !ok {
		// Never rely on a truncated prefix, even for an invalid input.
		s.all = true
	}
}

func (s *snapshot) tracked(point string) bool {
	if s.all || point == "/" {
		return true
	}
	sum, valid := s.scopeDigest(point, false)
	if !valid {
		return true
	}
	if s.dense != nil {
		return s.dense.probe(sum, false)
	}
	_, ok := s.scopes[sum]
	return ok
}

func (s *snapshot) affected(old, next table, process bool) bool {
	changed := func(a, b table) bool {
		for id, row := range a.rows {
			if row == b.rows[id] || row.point == "" && !process {
				continue
			}
			if process || s.tracked(row.point) {
				return true
			}
		}
		return false
	}
	return changed(old, next) || changed(next, old)
}

const (
	maxMountAttempts = 4
	mountRetryWindow = 50 * time.Millisecond
)

// The standalone snapshots used for observations have no mapped sources.
func (s *snapshot) refresh(first bool) error {
	return s.refreshWith(first, nil)
}

func (r *Root) refresh(first bool) error {
	return r.snapshot.refreshWith(first, r.sources)
}

// Retry a failed read within the existing time bound. A malformed table
// or a witnessed change is final, even if the old state later returns.
func (s *snapshot) refreshWith(first bool, sources map[Mount]string) error {
	start := time.Now()
	for attempt := 0; attempt < maxMountAttempts; attempt++ {
		if attempt != 0 {
			if time.Since(start) >= mountRetryWindow {
				break
			}
			time.Sleep(time.Millisecond)
			if time.Since(start) >= mountRetryWindow {
				break
			}
		}
		err := s.refreshOnce(first, sources)
		if err != errTableRead {
			return err
		}
	}
	return ErrUnreadable
}

var errTableRead = errors.New("mount table read failed")

// Both sides of the bracket must agree on every relevant row. Compare
// each observation immediately, against the last one for that namespace.
// Publish only complete tables, so a later descent into a previously
// unrelated subtree checks its current mounts before touching the path.
func (s *snapshot) refreshOnce(first bool, sources map[Mount]string) error {
	previous := [3]table{s.host, s.self, s.process}
	next := previous
	count := 2
	if s.pid != 0 {
		count++
	}
	updated := false
	for step := 0; step < 2*count-1; step++ {
		i := min(step, 2*count-2-step)
		s.stats.MountInfo++
		raw, err := s.load([3]int{1, 0, s.pid}[i])
		if errors.Is(err, ErrDescriptors) {
			return ErrDescriptors
		}
		if err != nil {
			if len(raw) != 0 {
				return ErrUnreadable
			}
			if i == 2 && errors.Is(err, os.ErrNotExist) {
				return ErrChanged
			}
			return errTableRead
		}
		if bytes.Equal(raw, next[i].raw) && len(raw) != 0 {
			continue
		}
		t := previous[i]
		if len(raw) == 0 || !bytes.Equal(raw, t.raw) {
			t, err = parseTable(bytes.Clone(raw))
			if err != nil {
				return ErrUnreadable
			}
		}
		if first && step >= count && s.pid != 0 && sources == nil {
			// A container's physical root is not known until the middle
			// read. Protect its entire ancestry on both outer views.
			root := next[2].at("/")
			base, _, err := next[0].backing(root)
			if err != nil {
				return err
			}
			s.track(base)
			sources = map[Mount]string{root: base}
		}
		if !first || step >= count {
			if s.affected(next[i], t, i == 2) {
				return ErrMountChanged
			}
			if i == 0 {
				// Even a different point can introduce a competing alias.
				// Check the opening read too, before another read can fail
				// or the alias can disappear from the closing table.
				for m, old := range sources {
					if p, _, err := t.backing(m); err != nil || p != old {
						return ErrMountChanged
					}
				}
			}
		}
		next[i] = t
		updated = true
	}
	s.host, s.self, s.process = next[0], next[1], next[2]
	if updated && !first {
		s.stats.UnrelatedChanges++
	}
	return nil
}

func (r *Root) local(m Mount) bool {
	switch m.Type {
	case "ext4", "xfs", "btrfs", "zfs", "vfat", "tmpfs":
		return true
	case "overlay":
		return r.policy.LocalOverlay != nil && r.policy.LocalOverlay(m)
	}
	return false
}

// A private read-only bind can subdivide a host mount, but must still
// describe the exact same filesystem location. Never accept a missing host
// mount just because its parent happens to be on the same device.
func (r *Root) expected(p string) (Mount, error) {
	h, s := r.host.at(p), r.self.at(p)
	if !r.local(h) || !h.sameFS(s) || !below(s.Point, h.Point) || s.location(p) != h.location(p) {
		return Mount{}, ErrMountSkipped
	}
	return s, nil
}

// Match by filesystem coordinates, not by runtime path conventions.
// Volumes can be subdirectories, the process root must match exactly.
func (t table) backing(m Mount) (string, Mount, error) {
	var best Mount
	ambiguous := false
	for _, h := range t.points {
		if !h.sameFS(m) || !below(m.Root, h.Root) || (m.Point == "/" && h.Root != m.Root) {
			continue
		}
		if len(h.Root) > len(best.Root) {
			best, ambiguous = h, false
		} else if len(h.Root) == len(best.Root) {
			ambiguous = true
		}
	}
	if best.ID == 0 || ambiguous || best.Point == "/" && m.Point == "/" {
		return "", Mount{}, ErrWrongRoot
	}
	p := path.Join(best.Point, strings.TrimPrefix(m.Root, best.Root))
	if !validPath(p) || p == "/" || !dataPath(p) || t.at(p) != best {
		return "", Mount{}, ErrMountSkipped
	}
	return p, best, nil
}

func (r *Root) source(m Mount) (string, error) {
	p, best, err := r.host.backing(m)
	if err != nil {
		return "", err
	}
	if !r.local(best) {
		return "", ErrMountSkipped
	}
	if m.Point != "/" && (r.policy.Volume == nil || !r.policy.Volume(m.Point, p) || !dataPath(m.Point)) {
		return "", ErrMountSkipped
	}
	return p, nil
}

func dataPath(p string) bool {
	for _, blocked := range []string{"/proc", "/sys", "/dev", "/etc", "/run", "/var/run", "/tmp", "/var/tmp", "/boot"} {
		if below(p, blocked) {
			return false
		}
	}
	return true
}
