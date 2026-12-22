package fsaccess

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// Policy is supplied by the reader, never by file contents. Allow must
// authorise both the requested and resolved logical paths. Volume must
// positively establish a permitted data directory at both ends. LocalOverlay
// requires independent evidence for the backing store. Nil denies each.
// Trace is for synthetic fixtures only. It receives attempts, not successes.
type Policy struct {
	Allow func(logical string) bool
	// Listed permits an existence check only, never opening a denied
	// destination. It applies exclusively after a symbolic link.
	Listed       func(logical string) bool
	Volume       func(logical, host string) bool
	LocalOverlay func(host Mount) bool
	CheckProcess func() error
	Trace        func(operation, name string)
	// Enable only for readers of content-addressed stores such as pnpm.
	AllowHardlinks bool
}

// Stats counts verification I/O without retaining paths or input text.
type Stats struct {
	MountInfo, FDInfo, Lstat, Fstat, Fstatfs uint64
	UnrelatedChanges, InvalidNames           uint64
	listings                                 uint64
	directory                                [2]uint64
}

func (r *Root) Stats() Stats { return r.stats }

// DirectorySince identifies the directory of a single complete ReadDir
// between two snapshots of this root. A wrapper may have issued no listing
// or several. Neither case proves the identity of the returned list.
func (s Stats) DirectorySince(before Stats) [2]uint64 {
	if s.listings != before.listings+1 {
		return [2]uint64{}
	}
	return s.directory
}

// Root implements FS over absolute logical names. Use sequentially within
// one inventory attempt. Discard results on any verification or Close error.
type Root struct {
	snapshot
	provedContainer bool
	policy          Policy
	base            *node
	pins            []*node
	anchor          *os.Root
	held            *node
	failure         error
	opened          int
	sources         map[Mount]string
}

var _ FS = (*Root)(nil)

func NewHost(policy Policy) (*Root, error) {
	return newRoot(0, policy, nil, liveTable)
}

// NewContainer requires a live check of the process, group and container list and a parser
// proving a valid os-release or nonempty package database through this FS.
func NewContainer(pid int, policy Policy, prove func(FS) (bool, error)) (*Root, error) {
	if pid <= 0 || policy.CheckProcess == nil || prove == nil {
		return nil, ErrWrongRoot
	}
	return newRoot(pid, policy, prove, liveTable)
}

func newRoot(pid int, policy Policy, prove func(FS) (bool, error), load func(int) ([]byte, error)) (*Root, error) {
	r := &Root{snapshot: snapshot{pid: pid, load: load}, policy: policy}
	base := "/"
	if err := r.refresh(true); err != nil {
		return nil, err
	}
	if pid != 0 {
		source, err := r.source(r.process.at("/"))
		if err != nil {
			return nil, err
		}
		base = source
		r.track(base)
		r.sources = map[Mount]string{r.process.at("/"): base}
	}
	if _, err := r.expected(base); err != nil {
		return nil, err
	}
	m, err := r.expected("/")
	if err != nil {
		return nil, err
	}
	if err := r.current(); err != nil {
		return nil, err
	}
	r.trace("anchor", "/")
	r.anchor, err = os.OpenRoot("/")
	if err != nil {
		return nil, accessError(err)
	}
	r.trace("reopen", "/")
	f, err := r.anchor.Open(".")
	if err != nil {
		r.anchor.Close()
		return nil, accessError(err)
	}
	r.stats.Lstat++
	r.trace("lstat", "/")
	info, err := r.anchor.Lstat(".")
	if err != nil {
		f.Close()
		r.anchor.Close()
		return nil, accessError(err)
	}
	r.held = &node{physical: "/", dir: r.anchor, file: f, info: info, mount: m}
	initial := &walk{Root: r}
	r.base, err = initial.backing(base)
	r.pins = initial.nodes
	if err != nil {
		r.release()
		return nil, err
	}
	if err := r.Check(); err != nil {
		r.release()
		return nil, err
	}
	if pid != 0 {
		ok, err := prove(r)
		if check := r.Check(); check != nil {
			err = check
		} else if err != nil {
			err = proofError(err)
		}
		if err != nil || !ok {
			r.release()
			if err != nil {
				return nil, err
			}
			return nil, ErrEmptyRoot
		}
		r.provedContainer = true
	}
	return r, nil
}

func proofError(err error) error {
	for _, known := range []error{ErrMountSkipped, ErrMountChanged, ErrWrongRoot, ErrEmptyRoot,
		ErrChanged, ErrEscape, ErrLinks, ErrUnreadable, ErrDenied, ErrNotRegular, ErrTooLarge,
		ErrDescriptors, ErrHardlink} {
		if errors.Is(err, known) {
			return known
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		return ErrEmptyRoot
	}
	return ErrUnreadable
}

func accessError(err error) error {
	switch {
	case errors.Is(err, os.ErrPermission):
		return ErrUnreadable
	case errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE):
		return ErrDescriptors
	default:
		return ErrUnreadable
	}
}

func (p Policy) trace(op, name string) {
	if p.Trace != nil {
		p.Trace(op, name)
	}
}

func (r *Root) trace(op, p string) { r.policy.trace(op, p) }

func (r *Root) current() error {
	if r.failure != nil {
		return r.failure
	}
	if r.pid != 0 && r.policy.CheckProcess() != nil {
		return ErrChanged
	}
	before := r.stats.UnrelatedChanges
	if err := r.refresh(false); err != nil {
		r.failure = err
		return err
	}
	if before != r.stats.UnrelatedChanges {
		// A new alias elsewhere may destroy uniqueness even if none of
		// the original rows changed.
		for m, old := range r.sources {
			if p, err := r.source(m); err != nil || p != old {
				r.stats.UnrelatedChanges--
				r.failure = ErrMountChanged
				return r.failure
			}
		}
	}
	return nil
}

// Check must also succeed at the end of the observation.
func (r *Root) Check() error {
	if r.anchor == nil {
		return ErrUnreadable
	}
	if err := r.current(); err != nil {
		return err
	}
	if err := r.held.verify(r); err != nil {
		return err
	}
	for _, n := range r.pins {
		if err := n.verify(r); err != nil {
			return err
		}
	}
	return nil
}

func (r *Root) release() {
	(&walk{nodes: r.pins}).clear()
	r.pins = nil
	r.held.file.Close()
	r.anchor.Close()
	r.anchor = nil
}

func (r *Root) Close() error {
	err := r.Check()
	if err == nil && r.opened != 0 {
		err = ErrUnreadable
	}
	if r.anchor != nil {
		r.release()
	}
	return err
}

type node struct {
	physical string
	parent   *node
	dir      *os.Root
	file     *os.File
	info     fs.FileInfo
	mount    Mount
}

func (n *node) verify(r *Root) error {
	if n.parent != nil {
		r.stats.Lstat++
		now, err := n.parent.dir.Lstat(path.Base(n.physical))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return accessError(err)
		}
		if err != nil || !os.SameFile(n.info, now) || n.info.Mode().Type() != now.Mode().Type() {
			return ErrChanged
		}
	}
	if n.file == nil {
		return nil // symbolic link, never opened
	}
	r.stats.Fstat++
	now, err := n.file.Stat()
	if err != nil {
		return accessError(err)
	}
	if !os.SameFile(n.info, now) || n.info.Mode().Type() != now.Mode().Type() {
		return ErrChanged
	}
	if now.Mode().IsRegular() {
		if !r.policy.AllowHardlinks && infoOf(now).Nlink > 1 {
			return ErrHardlink
		}
		n.info = now // expose metadata from the descriptor rather than the path
	}
	r.stats.FDInfo++
	id, err := descriptorMount(n.file)
	if err != nil {
		return err
	}
	if id != n.mount.ID {
		return ErrMountSkipped
	}
	if n.mount.Type == "btrfs" {
		// Subvolumes can have anonymous st_dev numbers distinct from
		// mountinfo. Still require same-file identity above, the exact
		// private mount ID, and the filesystem type on this descriptor.
		const btrfsMagic = 0x9123683e
		var stat syscall.Statfs_t
		r.stats.Fstatfs++
		if syscall.Fstatfs(int(n.file.Fd()), &stat) != nil || stat.Type != btrfsMagic {
			return ErrMountSkipped
		}
	} else if infoOf(now).Dev != n.mount.Device {
		return ErrMountSkipped
	}
	return nil
}

// Retain even parents abandoned by a link until the final check. An
// exchanged ancestor must not turn a successful read into a valid result.
type walk struct {
	*Root
	nodes      []*node
	logical    string // verified location inside this root, never the backing path
	account    string // only for Accounts, never set by lookup
	metadata   bool   // discovery may inspect regular files without reading them
	listedLink bool
}

func (w *walk) clear() error {
	var err error
	for _, n := range w.nodes {
		if n.dir != nil && n.dir.Close() != nil {
			err = ErrUnreadable
		}
		if n.file != nil && n.file.Close() != nil {
			err = ErrUnreadable
		}
	}
	w.nodes = nil
	return err
}

func (w *walk) verify() error {
	if err := w.Check(); err != nil {
		return err
	}
	for _, n := range w.nodes {
		if err := n.verify(w.Root); err != nil {
			return err
		}
	}
	return nil
}

func (w *walk) child(parent *node, name string, backing bool, filePath string, inspectOnly bool) (*node, error) {
	open := filePath != ""
	if parent.dir == nil || !validName(name) || DeniedDirectory(name) || open && (path.Base(filePath) != name || DeniedName(filePath, true) && (w.account == "" || name != w.account || parent.parent != w.base || path.Base(parent.physical) != "etc")) {
		return nil, ErrDenied
	}
	if len(w.nodes) >= maxSteps {
		return nil, ErrTooLarge
	}
	p := path.Join(parent.physical, name)
	// Track the exact physical step, including container paths and link
	// targets, before refreshing either view or touching the path.
	w.track(p)
	if err := w.current(); err != nil {
		return nil, err
	}
	m, err := w.expected(p)
	if err != nil {
		return nil, err
	}
	if len(p) > maxPath || w.pid != 0 && !backing && m.ID != parent.mount.ID {
		return nil, ErrMountSkipped // a host-only mount inside a container
	}
	w.trace("lstat", p)
	w.stats.Lstat++
	info, err := parent.dir.Lstat(name)
	if err != nil {
		if !backing && errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, accessError(err)
	}
	n := &node{parent: parent, physical: p, info: info, mount: m}
	w.nodes = append(w.nodes, n)
	if inspectOnly {
		return nil, ErrDenied
	}
	if backing && !info.IsDir() {
		return nil, ErrWrongRoot
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return n, nil
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if info.Mode().IsRegular() && infoOf(info).Nlink > 1 && !w.policy.AllowHardlinks {
		return nil, ErrHardlink
	}
	if w.pid == 0 && info.Mode().IsRegular() {
		w.track(parent.physical)
	}
	if w.metadata && open && info.Mode().IsRegular() {
		return n, nil
	}
	if !info.IsDir() && !open {
		return nil, errors.Join(ErrNotRegular, ErrNotDirectory)
	}
	if err := w.current(); err != nil {
		return nil, err
	}
	if info.IsDir() {
		w.trace("dir", p)
	} else {
		w.trace("open", p)
	}
	n.file, err = openChild(parent.file, name, info.IsDir())
	if err != nil {
		if check := n.verify(w.Root); check != nil {
			return nil, check
		}
		return nil, accessError(err)
	}
	if err := n.verify(w.Root); err != nil {
		return nil, err
	}
	if info.IsDir() {
		// Only our own pinned directory descriptor may be rebound. Opening
		// the name again would let a concurrent symlink bypass the policy.
		w.trace("reopen", p)
		n.dir, err = os.OpenRoot("/proc/self/fd/" + strconv.FormatUint(uint64(n.file.Fd()), 10))
		if err != nil {
			return nil, accessError(err)
		}
		w.stats.Lstat++
		current, err := n.dir.Lstat(".")
		if err != nil {
			return nil, accessError(err)
		}
		if !os.SameFile(current, info) {
			return nil, ErrChanged
		}
	}
	return n, w.current()
}

func (w *walk) backing(p string) (*node, error) {
	if _, err := w.expected(p); err != nil {
		return nil, err
	}
	n := w.held
	if p != "/" {
		for part := range strings.SplitSeq(p[1:], "/") {
			next, err := w.child(n, part, true, "", false)
			if err != nil {
				return nil, err
			}
			n = next
		}
	}
	return n, nil
}

// DeniedDirectory uses exact components. Prefixes like secretstorage
// occur in ordinary installation directories and are not file names.
func DeniedDirectory(name string) bool {
	switch strings.ToLower(name) {
	case ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".password-store",
		"secrets", ".secrets", "credentials", ".credentials", "gcloud", "keyrings", ".m2", ".gradle":
		return true
	}
	return false
}

func permitted(p string, directory bool) bool {
	if !validPath(p) || below(p, "/proc") || below(p, "/sys") {
		return false
	}
	for part := range strings.SplitSeq(p, "/") {
		if DeniedDirectory(part) {
			return false
		}
	}
	return directory || !DeniedName(p, true)
}

// ErrMasked is a final symlink to the null device. Never enter /dev to
// identify a mask, and never treat a direct request for a device as one.
var ErrMasked = errors.New("masked")

// ErrListedLink marks failures while resolving a link from a listing.
// The error joined to it is always a path-free access class.
var ErrListedLink = errors.New("listed link")

// ErrNotDirectory means that a regular file cannot hold a child.
var ErrNotDirectory = errors.New("not a directory")

func maskedLink(dir, target string) bool {
	if path.IsAbs(target) {
		return target == "/dev/null"
	}
	// Only collapse leading parent steps through the verified stack.
	// Cleaning an arbitrary target could erase another, unresolved link.
	for {
		switch {
		case strings.HasPrefix(target, "./"):
			target = target[2:]
		case strings.HasPrefix(target, "../") && dir != "/":
			dir, target = path.Dir(dir), target[3:]
		default:
			return dir == "/" && target == "dev/null" || dir == "/dev" && target == "null"
		}
	}
}

func hiddenHostRoot(p string) bool {
	switch p {
	case "/tmp", "/var/tmp", "/run", "/var/run", "/dev/shm":
		return true
	}
	return false
}

func (w *walk) resolve(p string, directory bool) (*node, error) {
	if !permitted(p, directory) || w.policy.Allow == nil || !w.policy.Allow(p) {
		return nil, ErrDenied
	}
	if w.pid == 0 {
		w.track(p)
	}
	if err := w.Check(); err != nil {
		return nil, err
	}
	stack := []*node{w.base}
	logical := "/"
	pending := strings.Split(p[1:], "/")
	hops := 0
	// Link expansions form a prefix of pending. A nested link adds to
	// that prefix without discarding the remainder of its outer target.
	targetLeft := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		inTarget := targetLeft > 0
		if inTarget {
			targetLeft--
		}
		switch part {
		case "", ".":
			continue
		case "..":
			if len(stack) == 1 {
				return nil, ErrEscape
			}
			stack = stack[:len(stack)-1]
			logical = path.Dir(logical)
			continue
		}
		next := path.Join(logical, part)
		// The discovery unit hides these host trees. An empty substitute
		// cannot establish absence. Container paths use their own mounts.
		if hops != 0 && w.pid == 0 && hiddenHostRoot(next) {
			return nil, ErrMountSkipped
		}
		if !permitted(next, directory || len(pending) > 0) {
			return nil, ErrDenied
		}
		inspectOnly := len(pending) == 0 && !w.policy.Allow(next)
		if inspectOnly && !w.listedLink {
			return nil, ErrDenied
		}
		parent := stack[len(stack)-1]
		var n *node
		var err error
		if m, ok := w.process.points[next]; ok {
			source, err := w.source(m)
			if err != nil {
				return nil, err
			}
			if inspectOnly {
				return nil, ErrDenied
			}
			w.track(source)
			w.sources[m] = source
			n, err = w.backing(source)
			if err != nil {
				return nil, err
			}
		} else {
			filePath := ""
			if !directory && len(pending) == 0 {
				filePath = next
			}
			n, err = w.child(parent, part, false, filePath, inspectOnly)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					if w.pid == 0 && (hiddenHostRoot(logical) || hiddenHostRoot(next)) {
						return nil, ErrMountSkipped
					}
					if inTarget && !w.listedLink {
						return nil, ErrUnreadable
					}
				}
				return nil, err
			}
		}
		if n.info.Mode()&fs.ModeSymlink == 0 {
			logical = next
			stack = append(stack, n)
			continue
		}
		hops++
		if hops == 1 && w.policy.Listed != nil {
			w.listedLink = w.policy.Listed(p)
		}
		if hops > 40 {
			return nil, ErrLinks
		}
		if err := w.current(); err != nil {
			return nil, err
		}
		w.trace("readlink", n.physical)
		target, err := parent.dir.Readlink(part)
		if check := n.verify(w.Root); check != nil {
			return nil, check
		}
		if err != nil {
			return nil, accessError(err)
		}
		if target == "" || len(target) > maxPath || !validText(target) {
			return nil, ErrDenied
		}
		if len(pending) == 0 && maskedLink(logical, target) {
			return nil, ErrMasked
		}
		if path.IsAbs(target) {
			stack = stack[:1]
			logical = "/"
		}
		parts := strings.Split(target, "/")
		targetLeft += len(parts)
		pending = append(parts, pending...)
		if len(pending) > maxSteps {
			return nil, ErrTooLarge
		}
	}
	if w.pid == 0 {
		w.track(logical)
	}
	if !w.policy.Allow(logical) {
		return nil, ErrDenied
	}
	w.logical = logical
	return stack[len(stack)-1], nil
}

func (r *Root) lookup(p string, directory bool) (*walk, *node, error) {
	w := &walk{Root: r}
	n, err := w.resolve(p, directory)
	if check := w.verify(); check != nil {
		err = check
	} else if err != nil && w.listedLink {
		err = errors.Join(ErrListedLink, err)
	}
	if err != nil {
		r.trace("deny", p)
		w.clear()
		return nil, nil, err
	}
	return w, n, nil
}

// DiscoveryMetadata follows the same checked walk as Stat but never
// opens the regular file at the end of an exploratory lookup. The file
// is independently opened and checked against this identity at use.
func (r *Root) DiscoveryMetadata(p string) (Info, error) {
	w := &walk{Root: r, metadata: true}
	n, err := w.resolve(p, false)
	if check := w.verify(); check != nil {
		err = check
	}
	if w.clear() != nil {
		return Info{}, ErrUnreadable
	}
	if err != nil {
		return Info{}, err
	}
	return infoOf(n.info), nil
}

// Stat follows checked logical links. A returned file is never a link.
func (r *Root) Stat(p string) (Info, error) {
	w, n, err := r.lookup(p, false)
	if err != nil {
		return Info{}, err
	}
	defer w.clear()
	return infoOf(n.info), nil
}

func (r *Root) StatFS(p string) (syscall.Statfs_t, error) {
	var result syscall.Statfs_t
	w, n, err := r.lookup(p, true)
	if err != nil {
		return result, err
	}
	defer w.clear()
	if !n.info.IsDir() {
		r.trace("deny", p)
		return result, ErrNotRegular
	}
	r.trace("statfs", n.physical)
	r.stats.Fstatfs++
	if syscall.Fstatfs(int(n.file.Fd()), &result) != nil {
		return syscall.Statfs_t{}, ErrUnreadable
	}
	if err := w.verify(); err != nil {
		return syscall.Statfs_t{}, err
	}
	return result, nil
}

// Truncated reports how many directory entries did not fit. AtLeast is
// set if the independent counting limit was reached.
type Truncated struct {
	Count   int
	AtLeast bool
}

func (e *Truncated) Error() string { return "truncated" }
func (e *Truncated) Unwrap() error { return ErrTooLarge }

func (r *Root) ReadDir(p string) ([]string, error) {
	r.stats.listings++
	r.stats.directory = [2]uint64{}
	w, n, err := r.lookup(p, true)
	if err != nil {
		return nil, err
	}
	defer w.clear()
	if !n.info.IsDir() {
		r.trace("deny", p)
		return nil, ErrNotRegular
	}
	r.trace("list", n.physical)
	// Never share the anchor's directory offset. Readdirnames does no
	// implicit stat of entries (not even on filesystems without d_type).
	r.trace("reopen", n.physical)
	f, err := n.dir.Open(".")
	if err != nil {
		return nil, accessError(err)
	}
	defer f.Close()
	const maxNames = 65536
	names, extra, err := r.names(f, p, maxNames)
	if err != nil {
		return nil, err
	}
	if err := w.verify(); err != nil {
		return nil, err
	}
	sort.Strings(names)
	if extra.Count != 0 {
		return names, extra
	}
	info := infoOf(n.info)
	r.stats.directory = [2]uint64{info.Dev, info.Ino}
	return names, nil
}

func (r *Root) names(f *os.File, dir string, limit int) ([]string, *Truncated, error) {
	var names []string
	var extra Truncated
	for scanned := 0; ; {
		batch, err := f.Readdirnames(1024)
		if err != nil && err != io.EOF {
			return nil, nil, ErrUnreadable
		}
		for _, name := range batch {
			scanned++
			switch {
			case !validName(name):
				r.stats.InvalidNames++
			case cmsConfigurationAt(dir, name):
				continue
			case len(names) < limit:
				names = append(names, name)
			default:
				extra.Count++
			}
		}
		if err == io.EOF || len(batch) == 0 {
			return names, &extra, nil
		}
		if scanned >= MaxCountedNames {
			extra.AtLeast = true
			return names, &extra, nil
		}
	}
}

func (r *Root) Open(p string) (io.ReadCloser, error) {
	w, n, err := r.lookup(p, false)
	if err != nil {
		return nil, err
	}
	if !n.info.Mode().IsRegular() {
		r.trace("deny", p)
		w.clear()
		return nil, ErrNotRegular
	}
	r.opened++
	return &checkedFile{w: w, f: n.file, info: infoOf(n.info)}, nil
}

// File is the value returned by Root.Open through the existing FS interface.
// Info describes the verified inode. No raw file or descriptor escapes.
type File interface {
	io.ReadCloser
	io.ReaderAt
	Info() Info
	Resolved() string
}

// WithFile is the reader entry point for streaming and random access.
// The callback's result cannot escape through the return value on a failed
// final check, even when it read just a prefix and never reached EOF.
func WithFile[T any](r *Root, p string, read func(File) (T, error)) (result T, err error) {
	var zero T
	f, err := r.Open(p)
	if err != nil {
		return zero, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			result, err = zero, closeErr
		} else if err != nil {
			result = zero
		}
	}()
	return read(f.(File))
}

type checkedFile struct {
	w       *walk
	f       *os.File
	info    Info
	checked time.Time
	bytes   int
	failed  error
}

func (f *checkedFile) Info() Info       { return f.info }
func (f *checkedFile) Resolved() string { return f.w.logical }

const verifyBytes = 16 << 20

func (f *checkedFile) check() error {
	if f.failed == nil {
		f.failed = f.w.verify()
		f.checked, f.bytes = time.Now(), 0
	}
	return f.failed
}

func (f *checkedFile) read(b []byte, read func([]byte) (int, error)) (int, error) {
	if f.f == nil {
		return 0, ErrUnreadable
	}
	if f.failed != nil || f.checked.IsZero() || f.bytes >= verifyBytes || time.Since(f.checked) >= 250*time.Millisecond {
		if err := f.check(); err != nil {
			return 0, err
		}
	}
	n, err := read(b)
	f.bytes += n
	if err != nil && err != io.EOF {
		f.failed = ErrUnreadable
	}
	if err != nil || f.bytes >= verifyBytes {
		if check := f.check(); check != nil {
			clear(b[:n])
			return 0, check
		}
	}
	return n, err
}

func (f *checkedFile) Read(b []byte) (int, error) {
	return f.read(b[:min(len(b), verifyBytes-f.bytes)], f.f.Read)
}

func (f *checkedFile) ReadAt(b []byte, offset int64) (int, error) {
	total := 0
	for {
		chunk := b[:min(len(b), verifyBytes-f.bytes)]
		n, err := f.read(chunk, func(dst []byte) (int, error) { return f.f.ReadAt(dst, offset) })
		total += n
		if err != nil || n == len(b) {
			return total, err
		}
		offset += int64(n)
		b = b[n:]
	}
}

func (f *checkedFile) Close() error {
	if f.f == nil {
		return ErrUnreadable
	}
	err := f.check()
	if closeErr := f.w.clear(); err == nil {
		err = closeErr
	}
	f.f = nil
	f.w.opened--
	if err != nil {
		f.w.failure = err
	}
	return err
}

// PinnedDir adds only metadata and one directory descent. Discovery's
// manifest and CMS views do not implement this privileged interface.
type PinnedDir interface {
	Dir
	Metadata(string) (Info, error)
	Subdir(string) (PinnedDir, error)
	Pointer() (string, error)
}

func (d *osDir) anchorDir() (*os.Root, error) {
	return os.OpenRoot("/proc/self/fd/" + strconv.FormatUint(uint64(d.file.Fd()), 10))
}
func (d *osDir) Metadata(name string) (Info, error) {
	if !validName(name) || DeniedName(name, true) {
		return Info{}, ErrDenied
	}
	a, err := d.anchorDir()
	if err != nil {
		return Info{}, err
	}
	defer a.Close()
	st, err := a.Lstat(name)
	if err != nil {
		return Info{}, err
	}
	return infoOf(st), nil
}
func (d *osDir) Pointer() (string, error) {
	a, err := d.anchorDir()
	if err != nil {
		return "", err
	}
	defer a.Close()
	return a.Readlink("current")
}
func (d *osDir) Subdir(name string) (PinnedDir, error) {
	st, err := d.Metadata(name)
	if err != nil || !st.IsDir {
		return nil, ErrDenied
	}
	f, err := openChild(d.file, name, true)
	if err != nil {
		return nil, err
	}
	child := &osDir{file: f}
	info, err := child.Info()
	if err != nil || info.Dev != st.Dev || info.Ino != st.Ino {
		f.Close()
		return nil, ErrChanged
	}
	return child, nil
}

// Accounts never exposes records, names or authentication fields. The
// collector's own IDs are zero when absent (ordinary container roots).
type Accounts struct {
	UID, GID, ListGID, ListUID uint32
	Homes                      []string
	Skipped                    int
}

func (r *Root) Accounts() (Accounts, error) {
	if r.pid != 0 || r.anchor == nil {
		return Accounts{}, ErrDenied
	}
	var a Accounts
	for _, name := range []string{"passwd", "group"} {
		data, err := r.accountFile(name)
		if err != nil || !a.parse(name, string(data)) {
			return Accounts{}, ErrUnreadable
		}
	}
	return a, nil
}

// ContainerPasswd is restricted to the already proven container. Only the
// discovery adapter consumes it, to derive homes before readers start.
func (r *Root) ContainerPasswd() ([]byte, error) {
	if !r.provedContainer || r.pid <= 0 || r.anchor == nil {
		return nil, ErrDenied
	}
	return r.accountFile("passwd")
}

func (r *Root) accountFile(name string) ([]byte, error) {
	if name != "passwd" && name != "group" || r.pid != 0 && (!r.provedContainer || name != "passwd") {
		return nil, ErrDenied
	}
	w := &walk{Root: r, account: name}
	etc, err := w.child(r.base, "etc", false, "", false)
	if err != nil || etc.dir == nil {
		w.clear()
		return nil, ErrUnreadable
	}
	n, err := w.child(etc, name, false, "/etc/"+name, false)
	if err != nil || n.file == nil || !n.info.Mode().IsRegular() || n.info.Size() > 1<<20 || infoOf(n.info).Nlink != 1 || w.verify() != nil {
		w.clear()
		return nil, ErrUnreadable
	}
	r.opened++
	f := &checkedFile{w: w, f: n.file, info: infoOf(n.info)}
	data, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if f.Close() != nil || err != nil || len(data) > 1<<20 {
		return nil, ErrUnreadable
	}
	return data, nil
}
func (a *Accounts) parse(name, data string) bool {
	if len(data) > 1<<20 || data == "" || strings.Count(strings.TrimSuffix(data, "\n"), "\n") >= 8192 {
		return false
	}
	groupSeen := false
	for line := range strings.SplitSeq(strings.TrimSuffix(data, "\n"), "\n") {
		if len(line) > 8192 {
			return false
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 4 {
			return false
		}
		id, ok := number(f[2])
		if !ok {
			return false
		}
		if name == "group" {
			if len(f) != 4 {
				return false
			}
			switch f[0] {
			case "inventory-discovery-read":
				if groupSeen || uint32(id) != a.GID || id == 0 {
					return false
				}
				groupSeen = true
			case "inventory-container-read":
				if a.ListGID != 0 || id == 0 {
					return false
				}
				a.ListGID = uint32(id)
			}
			continue
		}
		if len(f) != 7 {
			return false
		}
		if f[0] == "inventory-collector-containers" {
			if id == 0 || a.ListUID != 0 {
				return false
			}
			a.ListUID = uint32(id)
		}
		if f[0] == "inventory-discovery" {
			gid, ok := number(f[3])
			if !ok || id == 0 || gid == 0 || a.UID != 0 {
				return false
			}
			a.UID, a.GID = uint32(id), uint32(gid)
		}
		if id >= 1000 && id != 65534 {
			home := path.Clean(f[5])
			if !validPath(home) || strings.Contains(home, "\\") || strings.IndexFunc(home, func(r rune) bool { return !unicode.IsPrint(r) }) != -1 || home == "/" || home != strings.TrimRight(f[5], "/") {
				a.Skipped++
				continue
			}
			a.Homes = append(a.Homes, home)
		}
	}
	return name != "group" || a.UID == 0 || groupSeen
}
