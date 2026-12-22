package fsaccess

import (
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestKernelErrorDeparted(t *testing.T) {
	for _, cause := range []error{syscall.ENOENT, syscall.ESRCH, syscall.EPERM, syscall.EACCES, syscall.EIO} {
		err := kernelError(&os.PathError{Path: "BAIT", Err: cause})
		if err == nil || strings.Contains(err.Error(), "BAIT") ||
			errors.Is(err, os.ErrNotExist) != (cause == syscall.ENOENT || cause == syscall.ESRCH) {
			t.Error("kernel error classification", cause)
		}
	}
}

type mountStream struct {
	*strings.Reader
	closeErr error
	closed   bool
}

func (s *mountStream) Close() error {
	s.closed = true
	return s.closeErr
}

func TestMountPrefix(t *testing.T) {
	const root = "4 1 8:1 /jail / rw - ext4 device rw\n"
	const other = "2 1 8:1 / /tmp rw - ext4 device rw\n"
	for _, prefix := range []string{"", strings.Repeat(other, 120), strings.Repeat(other, 8000)} {
		f := &mountStream{Reader: strings.NewReader(prefix + root + strings.Repeat(other, 9000))}
		data, line, err := mountPrefix(f)
		if err != nil || !f.closed || len(data) > MountRootLimit {
			t.Fatal("prefix bound")
		}
		if len(prefix) >= MountRootLimit {
			if len(data) != MountRootLimit || line != nil {
				t.Fatal("read beyond limit")
			}
		} else if string(line) != root || len(data) >= len(prefix)+len(root)+4096 {
			t.Fatal("did not stop after root")
		}
	}
	f := &mountStream{Reader: strings.NewReader(root), closeErr: ErrUnreadable}
	if data, line, err := mountPrefix(f); data != nil || line != nil || err == nil {
		t.Fatal("accepted after failed close")
	}
}

func TestObserveNetworkInode(t *testing.T) {
	var events []string
	p := Policy{Trace: func(op, name string) { events = append(events, op+" "+name) }}
	pid := os.Getpid()
	first, err := p.NetworkInode(pid)
	must(t, err)
	second, err := p.NetworkInode(pid)
	must(t, err)
	expected := "stat /proc/" + strconv.Itoa(pid) + "/net/tcp"
	if first == 0 || first != second || !slices.Equal(events, []string{expected, expected}) {
		t.Fatal("unstable evidence or unexpected open")
	}
	for _, invalid := range []int{0, -1, 1 << 31} {
		n, err := p.NetworkInode(invalid)
		if n != 0 || !errors.Is(err, ErrDenied) {
			t.Fatal("invalid PID")
		}
	}
	n, err := p.NetworkInode(1<<31 - 1)
	if n != 0 || !errors.Is(err, ErrUnreadable) {
		t.Fatal("missing process")
	}
}

type syntheticProc struct {
	left     int
	closeErr error
}

func (d *syntheticProc) Close() error { return d.closeErr }

func (d *syntheticProc) Readdirnames(n int) ([]string, error) {
	if d.left == 0 {
		return nil, io.EOF
	}
	var names []string
	for range min(d.left, n) {
		names = append(names, strconv.Itoa(d.left))
		d.left--
	}
	return names, nil
}

func TestObservePIDLimitAndClose(t *testing.T) {
	ids, err := processIDs(&syntheticProc{left: 65537})
	var extra *Truncated
	if !errors.As(err, &extra) || extra.Count != 1 || len(ids) != 65536 {
		t.Fatal("limit not reported")
	}
	ids, err = processIDs(&syntheticProc{left: 2, closeErr: ErrUnreadable})
	if err == nil || ids != nil {
		t.Fatal("accepted after failed close")
	}
	var events []string
	p := Policy{Trace: func(op, name string) { events = append(events, op+" "+name) }}
	ids, err = p.PIDs()
	must(t, err)
	sys, err := p.System()
	must(t, err)
	if len(ids) == 0 || !slices.Contains(ids, 1) || sys.Cores < 1 || sys.PageSize == 0 || sys.Unit == 0 ||
		!slices.Equal(events, []string{"list /proc", "sysinfo "}) {
		t.Fatal("missing kernel evidence")
	}
}

func TestObserveNoRemoteOrPseudoStat(t *testing.T) {
	f := setup(t)
	for i, typ := range []string{"nfs4", "autofs", "proc", "sysfs", "tmpfs", "overlay", "fuse.sshfs", "cifs",
		"smb3", "glusterfs", "ceph", "nfs", "squashfs", "fuse.lxcfs", "selinuxfs", "rpc_pipefs", "unknown"} {
		row := strconv.Itoa(i+200) + " 1 0:23 / /BAIT-" + typ + " rw - " + typ + " BAIT rw,BAIT\n"
		f.tables[0] += row
		f.tables[1] += row
	}
	const stacked = "600 201 0:44 / /BAIT-autofs rw - binfmt_misc dummy rw\n"
	f.tables[0] += stacked
	f.tables[1] += stacked
	active := func() bool { return true }
	out, err := f.policy.disks([]byte(f.tables[1]), active, f.load)
	must(t, err)
	if len(out.Local) != 1 || out.Local[0].Point != "/" || out.Skipped != 1 || !slices.Contains(f.events, "statfs /") {
		t.Fatal("bad disk selection", out.Skipped)
	}
	for _, event := range f.events {
		if strings.Contains(event, "BAIT") {
			t.Fatal("unexpected access")
		}
	}
	_, err = f.policy.disks([]byte("changed\n"), active, f.load)
	want(t, err, ErrMountChanged)
	for _, raw := range []string{"", "1 0 1:1 / /", "version-99\n", strings.Repeat("x", maxTable+1)} {
		f.tables[1] = raw
		if _, err := f.policy.disks([]byte(raw), active, f.load); err == nil {
			t.Fatal("accepted malformed table")
		}
	}
}

func TestObserveCgroup(t *testing.T) {
	for _, invalid := range []string{"", "1", "v2\n", "42\n0\n", "-1\n", "18446744073709551616\n", strings.Repeat("1", 22) + "\n"} {
		if _, err := memoryValue([]byte(invalid)); err == nil {
			t.Fatal("accepted invalid memory")
		}
	}
	if n, err := memoryValue([]byte("12345\n")); err != nil || n != 12345 {
		t.Fatal("rejected memory")
	}
	for _, raw := range []string{"", "0::/missing", "1:cpu:/old\n", "0::/../BAIT\n", "0::/a/../../b\n", "0::/\n",
		"0::/a\n0::/b\n", "0::/.ssh/x\n", "0::/x//b\n", "0::/" + strings.Repeat("a", 8192) + "\n"} {
		if _, err := unified([]byte(raw)); err == nil {
			t.Fatal("accepted invalid group")
		}
	}
	group, err := unified([]byte("0::/system.slice/BAIT.scope\n"))
	must(t, err)
	const raw = "1 0 8:1 / / rw - ext4 local rw\n2 1 0:2 / /sys ro - sysfs sysfs ro\n3 2 0:3 / /sys/fs/cgroup ro - cgroup2 none ro\n"
	tab, err := parseTable([]byte(raw))
	must(t, err)
	file := cgroupBase + group + "/memory.current"
	if !unifiedMount(tab, tab, file) {
		t.Fatal("lost unified hierarchy")
	}
	for _, row := range []string{"4 3 0:4 / /sys/fs/cgroup/system.slice ro - nfs BAIT ro\n", "5 3 0:4 / " + file + " ro - autofs BAIT ro\n"} {
		other, err := parseTable([]byte(raw + row))
		must(t, err)
		if unifiedMount(other, tab, file) || unifiedMount(tab, other, file) {
			t.Fatal("accepted nested mount")
		}
	}
}

func TestDiskBatchTracksOnlyMeasuredPaths(t *testing.T) {
	for _, changed := range []string{"/", "/var/lib/docker/new"} {
		f := setup(t)
		calls := [2]int{}
		got, err := f.policy.disks([]byte(f.tables[1]), func() bool { return true }, func(pid int) ([]byte, error) {
			calls[pid]++
			raw := f.tables[pid]
			if calls[pid] == 2 && pid == 1 {
				if changed == "/" {
					raw = strings.Replace(raw, " ro ", " rw ", 1)
				} else {
					raw += "407 1 0:23 / " + changed + " rw - tmpfs tmpfs rw\n"
				}
			}
			return []byte(raw), nil
		})
		must(t, err)
		if calls != [2]int{2, 2} || len(got.Local)+got.Skipped != 1 || (got.Skipped == 1) != (changed == "/") {
			t.Fatal("bad disk batch", calls, got)
		}
	}
}

func TestDiskIdentityAndStorage(t *testing.T) {
	for _, kind := range []string{"ext4", "vfat", "xfs", "btrfs", "zfs"} {
		a := Mount{Type: kind, Device: 1}
		b := Mount{Type: kind, Device: 2}
		useID := kind == "btrfs" || kind == "zfs"
		if (diskIdentity(a, [2]int32{1}) == diskIdentity(b, [2]int32{1})) != useID ||
			(diskIdentity(a, [2]int32{1}) == diskIdentity(a, [2]int32{2})) == useID {
			t.Fatal(kind)
		}
	}
	f := setup(t)
	for i, point := range []string{"/var/lib/docker/BAIT", "/var/lib/containers/storage/BAIT",
		"/var/lib/containerd/BAIT", "/var/lib/kubelet/pods/BAIT", "/home/user/.local/share/containers/BAIT"} {
		row := strconv.Itoa(i+200) + " 1 0:23 / " + point + " rw - zfs local rw\n"
		f.tables[0] += row
		f.tables[1] += row
	}
	got, err := f.policy.disks([]byte(f.tables[1]), func() bool { return true }, f.load)
	must(t, err)
	if len(got.Local) != 1 || got.Skipped != 0 || got.Limited != 0 || containerStorage("/var/lib/docker-backups") {
		t.Fatal(got)
	}
	for _, event := range f.events {
		if strings.Contains(event, "BAIT") {
			t.Fatal("touched container storage")
		}
	}
}

func TestDiskRowLimit(t *testing.T) {
	var out Disks
	for i := range 513 {
		out.addDisk(Disk{Mount: Mount{Device: uint64(i + 1)}})
	}
	if len(out.Local) != 512 || out.Limited != 1 || out.Local[511].Device != 512 {
		t.Fatal("wrong filesystem boundary", len(out.Local), out.Limited)
	}
}
