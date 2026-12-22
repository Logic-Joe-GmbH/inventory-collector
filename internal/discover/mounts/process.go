package mounts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/observe"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Source belongs to discovery. Host lends a fresh metered view per call,
// propagating close errors. Never retain a reader lease across callbacks.
// Network returns the inode of /proc/<pid>/net/tcp, or zero when unavailable.
// Host comparison uses PID 1 (the collector has its own private network).
type Source struct {
	PIDs    func() ([]int, error)
	Host    func(context.Context, func(contract.Input) error) error
	Network func(int) uint64
}

type process struct {
	pid, parent, inner int
	nested             bool
	start              uint64
	group, mounts      [32]byte
}

type Group struct {
	ID, Runtime string `json:"-"`
	PID         int    `json:"-"`
	Problem     error  `json:"-"`
	init        process
	members     []int
	root        fsaccess.Mount
	host        *table
}

type Snapshot struct {
	Groups     []*Group `json:"-"`
	Incomplete bool
	Skipped    int
	Truncated  bool
	source     Source
	byPID      map[int]*Group
	procs      map[int]process
	lookups    chan struct{}
}

var scope = regexp.MustCompile("^(docker|libpod|cri-containerd)-([a-f0-9]{64})(?:[.]scope)?$")
var fullID = regexp.MustCompile("^[a-f0-9]{64}$")
var userService = regexp.MustCompile("^user@[0-9]+[.]service$")

func classify(p string, host table, root fsaccess.Mount) (string, string) {
	parts := strings.Split(p, "/")
	user, machine, lxd := false, false, false
	runtime, id := "", ""
	for i, part := range parts {
		user = user || userService.MatchString(part)
		machine = machine || part == "machine.slice"
		lxd = lxd || part == "snap.lxd.daemon.service" || part == "lxd.service" || part == "lxd"
		switch {
		case scope.MatchString(part):
			m := scope.FindStringSubmatch(part)
			if id != "" {
				return "unknown", p
			}
			runtime, id = m[1], m[2]
		case part == "docker" && i+1 < len(parts) && fullID.MatchString(parts[i+1]):
			if id != "" {
				return "unknown", p
			}
			runtime, id = "docker", parts[i+1]
		case strings.HasPrefix(part, "libpod-") || strings.HasPrefix(part, "cri-containerd-") ||
			strings.HasPrefix(part, "docker-") && strings.HasSuffix(part, ".scope"):
			return "unknown", p
		}
	}
	if id != "" {
		if runtime == "libpod" {
			runtime = "podman"
		}
		if user {
			if runtime == "cri-containerd" {
				return "unknown", p
			}
			runtime += "_rootless"
		}
		return runtime, id
	}
	for i, part := range parts {
		if name, ok := strings.CutPrefix(part, "lxc.payload."); ok && name != "" {
			if lxd || strings.HasPrefix(name, "lxd-") {
				return "lxd", name
			}
			return "lxc", name
		}
		if machine && strings.HasPrefix(part, "machine-") && strings.HasSuffix(part, ".scope") &&
			i+1 < len(parts) && parts[i+1] == "payload" {
			return "nspawn", part
		}
	}
	if len(parts) >= 3 {
		key := "/" + parts[1] + "/" + parts[2]
		if task, ok := host.tasks[key]; ok {
			if sameRoot(task, root) {
				return "containerd_standalone", key
			}
			return "unknown", p
		}
	}
	return "", ""
}

func stat(pid int, data []byte) (process, bool, bool) {
	prefix := strconv.Itoa(pid) + " ("
	end := bytes.LastIndex(data, []byte(") "))
	if len(data) > 8192 || !bytes.HasPrefix(data, []byte(prefix)) || end < len(prefix) || data[len(data)-1] != '\n' {
		return process{}, false, false
	}
	fields := strings.Fields(string(data[end+2:]))
	if len(fields) < 20 || len(fields[0]) != 1 {
		return process{}, false, false
	}
	parent, ok := number(fields[1], 31)
	flags, valid := number(fields[6], 64)
	start, good := number(fields[19], 64)
	skip := flags&0x200000 != 0 || fields[0] == "Z" || fields[0] == "X"
	return process{pid: pid, parent: int(parent), start: start}, skip, ok && valid && good && (skip || start > 0)
}

func cgroup(data []byte) string {
	if len(data) == 0 || len(data) > 65536 || data[len(data)-1] != '\n' {
		return ""
	}
	group := ""
	for line := range strings.SplitSeq(string(data[:len(data)-1]), "\n") {
		hierarchy, tail, _ := strings.Cut(line, ":")
		controllers, p, found := strings.Cut(tail, ":")
		if _, ok := number(hierarchy, 32); !ok || !found || !clean(p) {
			return ""
		}
		if hierarchy == "0" && controllers == "" || controllers == "name=systemd" {
			if group != "" && group != p {
				return ""
			}
			group = p
		}
	}
	return group
}

// proc releases the metered buffer before the next file is opened.
// Scan reserves scratch space separately. Lookup retains only scalar evidence.
func proc(in contract.Input, pid int, name string, limit int64, use func([]byte) bool) error {
	b, err := in.Files.ReadProc(pid, name, limit)
	if err != nil {
		return err
	}
	defer in.Budget.Release(int64(len(b)))
	if int64(len(b)) > limit || !use(b) {
		return contract.ErrUnreadable
	}
	return nil
}

func readStat(in contract.Input, pid int) (process, error) {
	var p process
	var skip bool
	err := proc(in, pid, "stat", 8192, func(b []byte) bool {
		var ok bool
		p, skip, ok = stat(pid, b)
		return ok
	})
	if err == nil && skip {
		return process{}, contract.ErrNotExist
	}
	return p, err
}

// NSpid lists the outer PID first, then one per nested PID namespace.
func (p *process) status(b []byte) bool {
	if len(b) == 0 || len(b) > 65536 || b[len(b)-1] != '\n' {
		return false
	}
	found, memory := false, false
	for line := range bytes.SplitSeq(b, []byte("\n")) {
		if value, ok := bytes.CutPrefix(line, []byte("VmSize:")); ok {
			memory = len(bytes.TrimSpace(value)) != 0
		}
		value, ok := bytes.CutPrefix(line, []byte("NSpid:"))
		if !ok {
			continue
		}
		if found || len(value) > 512 {
			return false
		}
		fields := bytes.Fields(value)
		if len(fields) == 0 || len(fields) > 33 {
			return false
		}
		for i, field := range fields {
			n, ok := number(string(field), 31)
			if !ok || n == 0 || i == 0 && int(n) != p.pid {
				return false
			}
			p.inner = int(n)
		}
		found, p.nested = true, len(fields) > 1
	}
	if p.parent == 2 && !memory {
		p.pid = 0
		return true
	}
	return found
}

// Check runtime patterns first. A private service root or a chroot with
// no visible "/" does not prove a container in the host PID namespace.
func hostProcess(p process, cg string, host, root fsaccess.Mount) bool {
	if p.nested {
		return false
	}
	if sameRoot(root, host) {
		return true
	}
	return root.Type != "overlay" && !strings.HasPrefix(root.Type, "fuse") &&
		under(cg, "/system.slice", "/user.slice", "/init.scope")
}

func readTable(in contract.Input, pid int, host bool) (table, error) {
	var t table
	err := proc(in, pid, "mountinfo", maxTable, func(b []byte) bool {
		var ok bool
		t, ok = parseTable(b, host)
		return ok
	})
	return t, err
}

func readRoot(in contract.Input, pid int) (fsaccess.Mount, error) {
	var b []byte
	var err error
	if v, ok := in.Files.(interface{ ReadMountRoot(int) ([]byte, error) }); ok {
		b, err = v.ReadMountRoot(pid)
	} else {
		b, err = in.Files.ReadProc(pid, "mountinfo", fsaccess.MountRootLimit)
	}
	if err != nil {
		return fsaccess.Mount{}, err
	}
	defer in.Budget.Release(int64(len(b)))
	if len(b) == 0 {
		return fsaccess.Mount{}, nil // successfully read, no root line
	}
	if len(b) > fsaccess.MountRootLimit {
		return fsaccess.Mount{}, contract.ErrTooLarge
	}
	t, ok := parseTable(b, false)
	if !ok {
		return fsaccess.Mount{}, contract.ErrUnreadable
	}
	return t.root, nil
}

func inspect(in contract.Input, pid int) (process, string, fsaccess.Mount, error) {
	p, err := readStat(in, pid)
	if err != nil {
		if !errors.Is(err, contract.ErrNotExist) {
			if _, again := readStat(in, pid); errors.Is(again, contract.ErrNotExist) {
				err = again
			}
		}
		return process{}, "", fsaccess.Mount{}, err
	}
	var cg string
	err = proc(in, pid, "status", 65536, p.status)
	if err == nil && p.pid == 0 {
		return process{}, "", fsaccess.Mount{}, contract.ErrNotExist
	}
	if err == nil {
		err = proc(in, pid, "cgroup", 65536, func(b []byte) bool {
			cg = cgroup(b)
			p.group = sha256.Sum256(b)
			return cg != ""
		})
	}
	var root fsaccess.Mount
	if err == nil {
		root, err = readRoot(in, pid)
	}
	// A process may have exited after any of these reads. In particular
	// a zombie's empty mountinfo must never poison its live neighbours.
	if errors.Is(err, contract.ErrNotExist) {
		return process{}, "", fsaccess.Mount{}, err
	}
	after, statErr := readStat(in, pid)
	if statErr != nil {
		return process{}, "", fsaccess.Mount{}, statErr
	}
	if after.start != p.start {
		return process{}, "", fsaccess.Mount{}, fsaccess.ErrChanged
	}
	p.parent = after.parent
	return p, cg, root, err
}

func (g *Group) selectInit(s *Snapshot) {
	// exec and healthcheck processes may also have an external parent.
	// An inner PID 1 with an internal parent belongs to a nested sandbox.
	var oldest, leader process
	tied, leaders := false, 0
	for _, pid := range g.members {
		p := s.procs[pid]
		if s.byPID[p.parent] == g {
			continue
		}
		if p.inner == 1 {
			leader = p
			leaders++
		}
		if oldest.pid == 0 || p.start < oldest.start {
			oldest, tied = p, false
		} else if p.start == oldest.start {
			tied = true
		}
	}
	switch {
	case leaders == 1:
		g.init = leader
	case leaders == 0 && oldest.pid != 0 && !tied:
		g.init = oldest
	default:
		g.Problem = fsaccess.ErrWrongRoot
	}
	g.PID = g.init.pid
}

func (s *Snapshot) gap() {
	s.Incomplete = true
	s.Skipped++
}

// Keep comparable causes for Group.Same, never the underlying proc error.
// inspect already filters departed members. ENOENT on the full table
// means the selected init disappeared after its root was observed.
func (g *Group) tableFailure(err error) {
	switch {
	case g.Problem == fsaccess.ErrChanged, errors.Is(err, fsaccess.ErrChanged),
		errors.Is(err, fsaccess.ErrMountChanged), errors.Is(err, contract.ErrNotExist):
		g.Problem = fsaccess.ErrChanged
	case g.Problem == contract.ErrBudget, errors.Is(err, contract.ErrBudget):
		g.Problem = contract.ErrBudget
	case g.Problem != fsaccess.ErrUnreadable && errors.Is(err, fsaccess.ErrMountSkipped):
		g.Problem = fsaccess.ErrMountSkipped
	default:
		g.Problem = fsaccess.ErrUnreadable
	}
}

// Scan keeps enumeration separate from access to the contents of a root.
func Scan(src Source) *Snapshot {
	s := &Snapshot{source: src, byPID: make(map[int]*Group), procs: make(map[int]process), lookups: make(chan struct{}, 4)}
	if src.PIDs == nil || src.Host == nil {
		s.gap()
		return s
	}
	err := src.Host(context.Background(), func(in contract.Input) error {
		list := src.PIDs
		if scan, ok := in.Files.(interface{ ScanPIDs() ([]int, error) }); ok {
			// Enumerate and admit from the same fresh /proc snapshot.
			list = scan.ScanPIDs
		}
		pids, err := list()
		if err != nil || len(pids) > 65536 {
			_, truncated := err.(*fsaccess.Truncated)
			s.Truncated = truncated || len(pids) > 65536
			return contract.ErrUnreadable
		}
		const scratch = 32 << 20
		reserve := int64(scratch + len(pids)*512)
		if !in.Budget.Reserve(reserve) {
			return contract.ErrBudget
		}
		defer in.Budget.Release(reserve)
		host, err := readTable(in, 1, true)
		if err != nil {
			return fsaccess.ErrMountSkipped
		}
		groups := make(map[string]*Group)
		roots := make(map[int]fsaccess.Mount)
		owners := make(map[uint64]*Group)
		seen := make(map[int]bool)
		unknown := make(map[[32]byte]bool)
		for _, pid := range pids {
			if !in.Budget.Active() {
				return contract.ErrBudget
			}
			if pid < 1 || seen[pid] {
				s.gap()
				continue
			}
			seen[pid] = true
			p, cg, root, err := inspect(in, pid)
			if errors.Is(err, contract.ErrNotExist) {
				continue
			}
			if err != nil && cg == "" {
				s.gap()
				continue
			}
			runtime, id := classify(cg, host, root)
			if runtime == "" && !hostProcess(p, cg, host.root, root) {
				runtime = "unknown"
			}
			if runtime == "unknown" {
				key := sha256.Sum256([]byte(cg))
				if !unknown[key] {
					s.gap()
					unknown[key] = true
				}
				continue
			}
			if err != nil && runtime == "" {
				s.gap()
				continue
			}
			s.procs[pid] = p
			if runtime == "" {
				continue
			}
			key := runtime + ":" + id
			g := groups[key]
			if g == nil {
				g = &Group{Runtime: runtime, ID: strings.Clone(id), host: &host}
				groups[key] = g
				s.Groups = append(s.Groups, g)
			}
			if err != nil {
				g.tableFailure(err)
			}
			// Retain only the evidence needed after selecting the init.
			// Never keep a slice of a process's entire mount table alive.
			if root.ID != 0 {
				r := fsaccess.Mount{ID: root.ID, Device: root.Device, Point: "/"}
				if root.Root == "/" && len(root.Type) <= 255 {
					r.Root, r.Type = "/", strings.Clone(root.Type)
				}
				roots[pid] = r
			}
			g.members = append(g.members, pid)
			s.byPID[pid] = g
		}
		if _, ok := s.procs[1]; !ok {
			s.gap()
		}
		for _, g := range s.Groups {
			g.selectInit(s)
			if g.PID == 0 {
				continue
			}
			g.root = roots[g.PID]
			if g.root.ID == 0 {
				if g.Problem == nil {
					g.Problem = fsaccess.ErrMountSkipped
				}
				continue
			}
			if g.root.Root != "/" || sameRoot(g.root, host.root) {
				g.Problem = fsaccess.ErrWrongRoot
				continue
			}
			// All usable inits have root "/". Distinct groups cannot
			// claim the same device at that coordinate.
			if other := owners[g.root.Device]; other != nil {
				g.Problem, other.Problem = fsaccess.ErrWrongRoot, fsaccess.ErrWrongRoot
			} else {
				owners[g.root.Device] = g
			}
			for _, pid := range g.members {
				if r := roots[pid]; r.ID != 0 && r.Device != g.root.Device {
					g.Problem = fsaccess.ErrWrongRoot
				}
			}
		}
		for _, g := range s.Groups {
			if g.Supported() && g.Problem == nil {
				m, found := host.roots[position(g.root)]
				switch {
				case !found:
					g.Problem = fsaccess.ErrMountSkipped
				case m.ID == 0 || m.Point == "/":
					g.Problem = fsaccess.ErrWrongRoot
				case m.Type == "overlay" && !host.overlays[m]:
					g.Problem = fsaccess.ErrMountSkipped
				}
			}
			if g.Supported() && g.Problem == nil {
				t, err := readTable(in, g.PID, false)
				if err != nil {
					g.tableFailure(err)
				} else if !sameRoot(g.root, t.root) {
					g.Problem = fsaccess.ErrWrongRoot
				} else {
					g.init.mounts = t.hash
				}
			}
		}
		return nil
	})
	if err != nil {
		s.gap()
		s.Truncated = s.Truncated || err == contract.ErrBudget
		s.procs, s.byPID, s.Groups = nil, nil, nil
	}
	return s
}

// Starts includes unassigned, unsupported and deselected instances too.
func (s *Snapshot) Starts() []int {
	var out []int
	for _, g := range s.Groups {
		if g.PID != 0 {
			out = append(out, g.PID)
		}
	}
	slices.Sort(out)
	return out
}

// Lookup brackets each live observation with fresh process and namespace
// evidence. Only a stable, known host process can receive identity.Host.
func (s *Snapshot) Lookup(pid int, slots map[*Group]identity.SlotKey) observe.Location {
	old, ok := s.procs[pid]
	if !ok || s.source.Host == nil {
		return observe.Location{}
	}
	// Bound concurrent kernel reads and WithHost workers under TasksMax.
	s.lookups <- struct{}{}
	defer func() { <-s.lookups }()
	var network uint64
	if s.source.Network != nil {
		network = s.source.Network(pid)
	}
	g := s.byPID[pid]
	err := s.source.Host(context.Background(), func(in contract.Input) error {
		err := check(in, old, false, g == nil)
		if errors.Is(err, fsaccess.ErrChanged) {
			// A failed cgroup/status read alone cannot prove an exit.
			if _, again := readStat(in, pid); errors.Is(again, contract.ErrNotExist) {
				return again
			}
		}
		return err
	})
	if err != nil {
		return observe.Location{Departed: errors.Is(err, contract.ErrNotExist)}
	}
	if s.source.Network != nil && network != s.source.Network(pid) {
		network = 0
	}
	loc := observe.Location{Start: old.start, Network: network}
	if g != nil {
		if g.PID != 0 {
			loc.Slot = slots[g]
		}
	} else {
		loc.Slot = identity.Host
	}
	return loc
}

func check(in contract.Input, old process, mounts, status bool) error {
	now, err := readStat(in, old.pid)
	if err == nil && now.start != old.start {
		return fsaccess.ErrChanged
	}
	if err == nil {
		err = proc(in, old.pid, "cgroup", 65536, func(b []byte) bool {
			return old.group == sha256.Sum256(b)
		})
	}
	if err == nil && status {
		err = proc(in, old.pid, "status", 65536, func(b []byte) bool {
			return now.status(b) && now.pid == old.pid && now.inner == old.inner && now.nested == old.nested
		})
	}
	if err == nil && mounts {
		err = proc(in, old.pid, "mountinfo", maxTable, func(b []byte) bool {
			return old.mounts == sha256.Sum256(b)
		})
	}
	if err != nil && !errors.Is(err, contract.ErrBudget) {
		return fsaccess.ErrChanged
	}
	return err
}
