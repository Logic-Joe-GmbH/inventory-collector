package fsaccess

import (
	"bytes"
	"io"
	"os"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxPIDs = 65536

// NetworkInode compares the namespace-local tcp table to PID 1's table.
// Its inode is local evidence only. Never follow a final link or read data.
func (p Policy) NetworkInode(pid int) (uint64, error) {
	if pid < 1 || pid > 1<<31-1 {
		p.trace("deny", "net/tcp")
		return 0, ErrDenied
	}
	file := "/proc/" + strconv.Itoa(pid) + "/net/tcp"
	p.trace("stat", file)
	info, err := (OS{}).Stat(file)
	if err != nil || !info.Mode.IsRegular() || info.Nlink != 1 || info.Ino == 0 {
		return 0, ErrUnreadable
	}
	return info.Ino, nil
}

// PIDs enumerates only numeric proc entries, without resolving their links.
func (p Policy) PIDs() ([]int, error) {
	p.trace("list", "/proc")
	d, err := (OS{}).OpenDirNoFollow("/", "proc")
	if err != nil {
		return nil, ErrUnreadable
	}
	return processIDs(d.(*osDir).file)
}

type procDirectory interface {
	Readdirnames(int) ([]string, error)
	Close() error
}

func processIDs(dir procDirectory) (ids []int, err error) {
	defer func() {
		if dir.Close() != nil {
			ids, err = nil, ErrUnreadable
		}
		slices.Sort(ids)
	}()
	for seen := 0; ; {
		names, e := dir.Readdirnames(512)
		if e != nil && e != io.EOF {
			return nil, ErrUnreadable
		}
		for _, name := range names {
			seen++
			n, ok := number(name)
			if ok && n > 0 && n <= 1<<31-1 {
				if len(ids) == maxPIDs {
					return ids, &Truncated{Count: 1, AtLeast: true}
				}
				ids = append(ids, int(n))
			}
			if seen > maxPIDs+4096 {
				return ids, &Truncated{Count: 1, AtLeast: true}
			}
		}
		if e == io.EOF || len(names) == 0 {
			return ids, nil
		}
	}
}

// System contains kernel units. Conversion and range checks belong to observe.
type System struct {
	Uptime, SampledUnix          int64
	PageSize, Unit               uint64
	RAM, RAMFree, Swap, SwapFree uint64
	Loads                        [3]uint64
	Cores                        int
}

func (p Policy) System() (System, error) {
	p.trace("sysinfo", "")
	var info syscall.Sysinfo_t
	if syscall.Sysinfo(&info) != nil {
		return System{}, ErrUnreadable
	}
	return System{
		SampledUnix: time.Now().Unix(),
		Uptime:      info.Uptime, PageSize: uint64(os.Getpagesize()), Unit: uint64(info.Unit),
		RAM: info.Totalram, RAMFree: info.Freeram, Swap: info.Totalswap, SwapFree: info.Freeswap,
		Loads: info.Loads, Cores: runtime.NumCPU(),
	}, nil
}

type Disk struct {
	Mount
	BlockSize, Blocks, Free, Available, Files, FreeFiles uint64
}

type Disks struct {
	Local            []Disk
	Skipped, Limited int
}

const maxDisks = 512

// MeteredDisks charges the mount snapshots, including the lookahead on
// overflow. The caller has already reserved the batch's working memory.
func (p Policy) MeteredDisks(active func() bool, claim func(int) bool, refund func(int)) (Disks, error) {
	return p.diskBatch(nil, active, func(pid int) ([]byte, error) {
		if !claim(maxTable + 1) {
			return nil, ErrTooLarge
		}
		data, err := liveTable(pid)
		if err == nil {
			refund(maxTable + 1 - len(data))
		}
		return data, err
	})
}

func (p Policy) Disks(raw []byte, active func() bool) (Disks, error) {
	return p.disks(raw, active, liveTable)
}

func (p Policy) disks(raw []byte, active func() bool, load func(int) ([]byte, error)) (Disks, error) {
	if len(raw) == 0 || len(raw) > maxTable {
		return Disks{}, ErrMountSkipped
	}
	return p.diskBatch(raw, active, load)
}

// Compare complete rows, including stacked mounts, options and parents.
// A change affects only that mount point and its descendants.
func changedPoints(before, after table, changed map[string]bool) {
	for id, row := range before.rows {
		if row.point != "" && row != after.rows[id] {
			changed[row.point] = true
		}
	}
}

func diskChanged(point string, changed map[string]bool) bool {
	for {
		if changed[point] {
			return true
		}
		if point == "/" {
			return false
		}
		point = path.Dir(point)
	}
}

func containerStorage(point string) bool {
	for _, base := range []string{
		"/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/kubelet",
		"/run/docker", "/run/containerd", "/run/containers", "/run/kubelet",
		"/var/snap/docker/common/var-lib-docker", "/var/lib/rancher/k3s/agent/containerd",
	} {
		if below(point, base) {
			return true
		}
	}
	return strings.Contains(point+"/", "/.local/share/containers/") ||
		strings.Contains(point+"/", "/.local/share/docker/")
}

type diskID struct {
	device uint64
	kind   string
	fsid   [2]int32
}

func diskIdentity(m Mount, fsid [2]int32) diskID {
	if m.Type == "btrfs" || m.Type == "zfs" {
		return diskID{kind: m.Type, fsid: fsid}
	}
	return diskID{device: m.Device}
}

func (out *Disks) addDisk(d Disk) {
	if len(out.Local) >= maxDisks {
		out.Limited++
		return
	}
	out.Local = append(out.Local, d)
}

// Read both namespaces once on each side of the batch. During the walk
// Root still checks the exact mount ID and device on pinned descriptors.
// Its repeated refreshes use the same immutable bytes, never proc again.
func (p Policy) diskBatch(raw []byte, active func() bool, load func(int) ([]byte, error)) (Disks, error) {
	read := func(pid int) ([]byte, error) {
		if !active() {
			return nil, ErrTooLarge
		}
		if pid == 1 {
			p.trace("mounts", "/proc/1/mountinfo")
		} else {
			p.trace("mounts", "/proc/self/mountinfo")
		}
		return load(pid)
	}
	var initial [2][]byte
	for _, pid := range []int{1, 0} {
		data, err := read(pid)
		if err != nil {
			return Disks{}, err
		}
		initial[pid] = data
	}
	allow := p.Allow
	current := ""
	p.Allow = func(name string) bool {
		return name == current && (allow == nil || allow(name))
	}
	root, err := newRoot(0, p, nil, func(pid int) ([]byte, error) { return initial[pid], nil })
	if err != nil {
		return Disks{}, err
	}
	changed := make(map[string]bool)
	if raw != nil && !bytes.Equal(raw, root.host.raw) {
		old, err := parseTable(raw)
		if err != nil {
			root.Close()
			return Disks{}, ErrMountChanged
		}
		changedPoints(old, root.host, changed)
		changedPoints(root.host, old, changed)
	}
	initial[0], initial[1] = root.self.raw, root.host.raw
	var out Disks
	// This observation enumerates the whole table, including additions.
	root.all = true
	points := make([]string, 0, len(root.host.points))
	for point, m := range root.host.points {
		if containerStorage(point) || containerStorage(m.Root) {
			continue
		}
		switch m.Type {
		case "ext4", "xfs", "btrfs", "zfs", "vfat":
			points = append(points, point)
		case "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "securityfs",
			"debugfs", "tracefs", "configfs", "hugetlbfs", "mqueue", "pstore", "bpf", "ramfs",
			"efivarfs", "binfmt_misc", "fusectl", "nsfs", "overlay", "autofs", "squashfs",
			"fuse.lxcfs", "selinuxfs", "rpc_pipefs", "resctrl", "bdev", "rootfs", "sockfs",
			"pipefs", "anon_inodefs", "devfs", "usbfs", "vboxsf", "virtiofs", "9p",
			"cifs", "smb3", "ceph", "glusterfs", "fuse.glusterfs", "fuse.sshfs", "":
			// Known non-disks, remote filesystems and opaque stacks are
			// out of scope. The receiver rejects a positive skipped count for status "read".
		default:
			if !strings.HasPrefix(m.Type, "nfs") {
				out.Skipped++
			}
		}
	}
	// Shortest verified path wins. Bind aliases of exactly the same
	// filesystem root need no further statfs, even on a snapshot host.
	slices.SortFunc(points, func(a, b string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return strings.Compare(a, b)
	})
	seen := make(map[diskID]bool)
	type alias struct {
		device     uint64
		kind, root string
	}
	aliases := make(map[alias]bool)
	for i, point := range points {
		if !active() {
			out.Limited += len(points) - i
			break
		}
		current = point
		m := root.host.points[point]
		if diskChanged(point, changed) || m.ID == 0 {
			out.Skipped++
			continue
		}
		key := alias{m.Device, m.Type, m.Root}
		if aliases[key] {
			continue
		}
		v, e := root.StatFS(point)
		if e != nil || v.Bsize <= 0 {
			out.Skipped++
			continue
		}
		aliases[key] = true
		id := diskIdentity(m, v.Fsid.X__val)
		if seen[id] {
			continue
		}
		seen[id] = true
		out.addDisk(Disk{m, uint64(v.Bsize), v.Blocks, v.Bfree, v.Bavail, v.Files, v.Ffree})
	}
	if err := root.Close(); err != nil {
		return Disks{}, err
	}
	for pid, before := range []table{root.self, root.host} {
		data, err := read(pid)
		if err != nil {
			return Disks{}, err
		}
		if !bytes.Equal(before.raw, data) {
			after, err := parseTable(data)
			if err != nil {
				return Disks{}, err
			}
			changedPoints(before, after, changed)
			changedPoints(after, before, changed)
		}
	}
	out.Local = slices.DeleteFunc(out.Local, func(d Disk) bool {
		if diskChanged(d.Point, changed) {
			out.Skipped++
			return true
		}
		return false
	})
	return out, nil
}

const cgroupBase = "/sys/fs/cgroup"

func unified(data []byte) (string, error) {
	if len(data) == 0 || len(data) > 8192 || data[len(data)-1] != '\n' {
		return "", ErrUnreadable
	}
	group, ok := strings.CutPrefix(string(data[:len(data)-1]), "0::")
	if !ok || !validPath(group) || group == "/" || strings.Count(group, "/") > 64 ||
		len(group)+len(cgroupBase+"/memory.current") > maxPath {
		return "", ErrDenied
	}
	for part := range strings.SplitSeq(group[1:], "/") {
		if DeniedDirectory(part) {
			return "", ErrDenied
		}
	}
	return group, nil
}

// MemoryCurrent has no path argument. Only the canonical unified hierarchy
// and an identical process membership on both sides of the read are accepted.
func (p Policy) MemoryCurrent(pid int) (uint64, error) {
	data, err := p.ReadProc(pid, "cgroup", 8192)
	if err != nil {
		return 0, err
	}
	group, err := unified(data)
	if err != nil {
		return 0, err
	}
	view := snapshot{load: liveTable}
	file := cgroupBase + group + "/memory.current"
	view.track(file)
	if err := view.refresh(true); err != nil {
		return 0, err
	}
	if !unifiedMount(view.host, view.self, file) {
		return 0, ErrMountSkipped
	}
	value, err := p.readMemory(file, &view)
	if err != nil {
		return 0, err
	}
	after, err := p.ReadProc(pid, "cgroup", 8192)
	if err != nil || !bytes.Equal(data, after) || view.refresh(false) != nil {
		return 0, ErrChanged
	}
	return value, nil
}

func unifiedMount(host, self table, file string) bool {
	m := host.points[cgroupBase]
	if m.Type != "cgroup2" || m.Root != "/" || !m.sameFS(self.points[cgroupBase]) ||
		self.points[cgroupBase].Root != "/" {
		return false
	}
	for _, tab := range []table{host, self} {
		if sys := tab.points["/sys"]; sys.Type != "sysfs" || sys.ID == 0 || sys.Root != "/" {
			return false
		}
		for name := file; name != cgroupBase; name = path.Dir(name) {
			if !below(name, cgroupBase) || tab.at(name) != tab.points[cgroupBase] {
				return false
			}
		}
	}
	return true
}

// Descend from a pinned descriptor without following links. Check the
// mount ID of every opened component, including the final kernel file.
func (p Policy) readMemory(file string, view *snapshot) (uint64, error) {
	p.trace("anchor", "/")
	dir, err := (OS{}).OpenDirNoFollow("/", "")
	if err != nil {
		return 0, ErrUnreadable
	}
	parent := dir.(*osDir).file
	point := ""
	for part := range strings.SplitSeq(file[1:], "/") {
		point += "/" + part
		if err := view.refresh(false); err != nil {
			parent.Close()
			return 0, err
		}
		p.trace("cgroup", point)
		child, err := openChild(parent, part, point != file)
		closeErr := parent.Close()
		if err != nil {
			return 0, ErrUnreadable
		}
		id, err := descriptorMount(child)
		if closeErr != nil || err != nil || id != view.self.at(point).ID {
			child.Close()
			return 0, ErrMountChanged
		}
		parent = child
	}
	info, err := parent.Stat()
	if err != nil || !info.Mode().IsRegular() || infoOf(info).Nlink != 1 {
		parent.Close()
		return 0, ErrUnreadable
	}
	var buf [22]byte
	n, err := io.ReadFull(parent, buf[:])
	if parent.Close() != nil || err != io.ErrUnexpectedEOF || n < 2 || buf[n-1] != '\n' {
		return 0, ErrUnreadable
	}
	return memoryValue(buf[:n])
}

func memoryValue(data []byte) (uint64, error) {
	if len(data) < 2 || len(data) > 21 || data[len(data)-1] != '\n' {
		return 0, ErrUnreadable
	}
	value, err := strconv.ParseUint(string(data[:len(data)-1]), 10, 64)
	if err != nil {
		return 0, ErrUnreadable
	}
	return value, nil
}
