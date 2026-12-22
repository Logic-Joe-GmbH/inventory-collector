package discover

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

const (
	Output      = "/var/lib/inventory-collector-discovery"
	CheckFailed = "discovery_check_failed"
	Writable    = "unexpected_writable_mount"
)

type Proof struct {
	Accounts   fsaccess.Accounts
	Reason     string
	SafeOutput bool
}

type evidence struct {
	status, mounts, cgroup string
	accounts               fsaccess.Accounts
	sockets                [3]error
	journal                bool
	connect, huge          error
	files                  fsaccess.FS
}

func SelfCheck() Proof { return kernelEvidence(fsaccess.Policy{}).verify() }

func kernelEvidence(policy fsaccess.Policy) evidence {
	e := evidence{files: fsaccess.OS{}}
	read := func(name string) string {
		b, err := (fsaccess.Policy{}).ReadProc(os.Getpid(), name, 4<<20)
		if err != nil {
			return ""
		}
		return string(b)
	}
	e.status, e.mounts, e.cgroup = read("status"), read("mountinfo"), read("cgroup")
	if st, err := os.Stdout.Stat(); err == nil && st.Mode()&fs.ModeSocket != 0 {
		e.journal = true
		e.connect = syscall.Connect(1, &syscall.SockaddrUnix{Name: "/run/systemd/journal/stdout"})
	}
	probe := func(fd int, err error) error {
		if err == nil {
			syscall.Close(fd)
		}
		return err
	}
	e.sockets[0] = probe(syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0))
	e.sockets[1] = probe(syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0))
	e.sockets[2] = probe(syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_STREAM, 0))
	// W_OK is 2 on Linux.
	if strings.Contains(e.mounts, " /dev/hugepages ") {
		e.huge = syscall.Access("/dev/hugepages", 2)
	}
	root, err := fsaccess.NewHost(policy)
	if err == nil {
		accounts, err := root.Accounts()
		if root.Close() == nil && err == nil {
			e.accounts = accounts
		}
	}
	return e
}

func (e evidence) identityOK() bool {
	a := e.accounts
	if a.UID == 0 || a.GID == 0 || a.ListGID == 0 || a.GID == a.ListGID {
		return false
	}
	id := func(n uint32) string { return strconv.FormatUint(uint64(n), 10) }
	four := func(n uint32) string { return strings.TrimSpace(strings.Repeat(id(n)+" ", 4)) }
	const cap = "0000000000000004"
	want := map[string]string{"Uid": four(a.UID), "Gid": four(a.GID), "Groups": id(a.GID) + " " + id(a.ListGID), "CapEff": cap, "CapPrm": cap, "CapBnd": cap, "CapAmb": cap, "NoNewPrivs": "1", "Seccomp": "2"}
	seen := map[string]bool{}
	for line := range strings.SplitSeq(e.status, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok || want[key] == "" {
			continue
		}
		v := strings.Join(strings.Fields(val), " ")
		if seen[key] || v != want[key] && !(key == "Groups" && v == id(a.ListGID)+" "+id(a.GID)) {
			return false
		}
		seen[key] = true
	}
	return len(seen) == len(want)
}

type mount struct {
	id, parent, point, kind string
	dev                     uint64
	ro, receiving           bool
}

// A matching device alone is not visibility. Remove covered siblings before
// descending, so none of their children can reappear through the new /run.
func visible(data string) (map[string]mount, bool) {
	rows := map[string]mount{}
	children := map[string]map[string]string{}
	if len(data) > 4<<20 || !strings.HasSuffix(data, "\n") {
		return nil, false
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(data, "\n"), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		a, b := strings.Fields(left), strings.Fields(right)
		if !ok || len(a) < 6 || len(b) != 3 || rows[a[0]].id != "" || len(rows) >= 16384 {
			return nil, false
		}
		_, err1 := strconv.ParseUint(a[0], 10, 32)
		_, err2 := strconv.ParseUint(a[1], 10, 32)
		maj, minr, _ := strings.Cut(a[2], ":")
		hi, err3 := strconv.ParseUint(maj, 10, 12)
		lo, err4 := strconv.ParseUint(minr, 10, 20)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || a[0] == "0" {
			return nil, false
		}
		point := strings.NewReplacer("\\040", " ", "\\134", "\\").Replace(a[4])
		if !path.IsAbs(point) || point != path.Clean(point) || strings.Contains(point, "\\") {
			return nil, false
		}
		ro := false
		for _, field := range []string{a[5], b[2]} {
			opts := strings.Split(field, ",")
			if slices.Contains(opts, "ro") == slices.Contains(opts, "rw") {
				return nil, false
			}
			ro = ro || slices.Contains(opts, "ro")
		}
		m := mount{a[0], a[1], point, b[0], hi<<8 | lo&255 | (lo&^255)<<12, ro, false}
		for _, opt := range a[6:] {
			if strings.HasPrefix(opt, "shared:") || strings.HasPrefix(opt, "master:") || strings.HasPrefix(opt, "propagate_from:") {
				m.receiving = true
			}
		}
		rows[m.id] = m
		if children[m.parent] == nil {
			children[m.parent] = map[string]string{}
		}
		children[m.parent][point] = m.id
	}
	var root string
	done := map[string]bool{}
	for id := range rows {
		var chain []string
		for rows[id].id != "" && !done[id] {
			if len(chain) >= len(rows) {
				return nil, false
			}
			chain = append(chain, id)
			m := rows[id]
			if rows[m.parent].id == "" {
				if m.point != "/" || root != "" {
					return nil, false
				}
				root = id
			}
			id = m.parent
		}
		for _, k := range chain {
			done[k] = true
		}
	}
	if root == "" {
		return nil, false
	}
	out := map[string]mount{}
	queue := []string{root}
	for len(queue) > 0 {
		m := rows[queue[0]]
		queue = queue[1:]
		if upper := children[m.id][m.point]; upper != "" {
			queue = append(queue, upper)
			continue
		}
		if _, ok := out[m.point]; ok {
			return nil, false
		}
		out[m.point] = m
		for p, id := range children[m.id] {
			if !within(p, m.point) {
				return nil, false
			}
			queue = append(queue, id)
		}
	}
	return out, true
}

func (e evidence) verify() Proof {
	p := Proof{Accounts: e.accounts, Reason: CheckFailed}
	mounts, ok := visible(e.mounts)
	if !ok || !e.identityOK() {
		return p
	}
	pressure := ""
	for line := range strings.SplitSeq(e.cgroup, "\n") {
		if cg, ok := strings.CutPrefix(line, "0::"); ok {
			if pressure != "" || !path.IsAbs(cg) || path.Clean(cg) != cg {
				return p
			}
			pressure = path.Join("/sys/fs/cgroup", cg, "memory.pressure")
		}
	}
	unexpected := false
	for name, m := range mounts {
		if m.receiving || strings.HasPrefix(name, Output+"/") {
			return p
		}
		switch m.kind {
		case "cifs", "smb3", "autofs", "ceph", "glusterfs":
			return p
		}
		if strings.HasPrefix(m.kind, "nfs") || strings.HasPrefix(m.kind, "fuse.") || m.kind == "fuse" {
			return p
		}
		st, err := e.files.Stat(name)
		if err != nil || st.Dev != m.dev || st.Mode&fs.ModeSymlink != 0 {
			return p
		}
		if !m.ro {
			switch {
			case name == Output, name == "/proc" && m.kind == "proc", name == "/dev/pts" && m.kind == "devpts",
				name == "/dev/hugepages" && m.kind == "hugetlbfs" && errors.Is(e.huge, syscall.EACCES),
				name == pressure && m.kind == "cgroup2" && st.Mode.IsRegular():
			default:
				unexpected = true
			}
		}
	}
	out, err := e.files.Stat(Output)
	if err != nil || mounts[Output].id == "" || mounts[Output].ro || out.Mode != fs.ModeDir|0750 || out.UID != e.accounts.UID || out.GID != e.accounts.GID || !e.safeTree(Output, 0) {
		return p
	}
	p.SafeOutput = true
	if unexpected {
		p.Reason = Writable
		return p
	}
	for _, err := range e.sockets {
		if err != syscall.EAFNOSUPPORT {
			return p
		}
	}
	if !e.journal || e.connect != syscall.EPERM || !mounts["/run"].ro || !e.only("/run", "systemd") || !e.only("/run/systemd", "incoming") || !e.only("/run/systemd/incoming") {
		return p
	}
	for _, name := range []string{"/tmp", "/var/tmp", "/dev/shm", "/dev/mqueue"} {
		if !mounts[name].ro || mounts[name].kind != "tmpfs" || !e.only(name) {
			return p
		}
	}
	p.Reason = ""
	return p
}
func (e evidence) only(dir string, names ...string) bool {
	st, err := e.files.Stat(dir)
	if err != nil || !st.IsDir || st.Mode&fs.ModeSymlink != 0 {
		return false
	}
	got, err := e.files.ReadDir(dir)
	return err == nil && slices.Equal(got, names)
}
func (e evidence) safeTree(dir string, depth int) bool {
	list, err := e.files.ReadDir(dir)
	if err != nil || len(list) > 1024 {
		return false
	}
	for _, name := range list {
		file := path.Join(dir, name)
		st, err := e.files.Stat(file)
		if err != nil || st.UID != e.accounts.UID || st.GID != e.accounts.GID {
			return false
		}
		switch {
		case st.IsDir:
			if depth != 0 || !genPattern.MatchString(name) || st.Mode != fs.ModeDir|0750 || !e.safeTree(file, depth+1) {
				return false
			}
		case st.Mode&fs.ModeSymlink != 0:
			l, ok := e.files.(fsaccess.Linker)
			if !ok || depth != 0 || name != "current" && name != "current.new" {
				return false
			}
			target, err := l.Readlink(file)
			if err != nil || !genPattern.MatchString(target) {
				return false
			}
		case !st.Mode.IsRegular() || st.Nlink != 1:
			return false
		}
	}
	return true
}
