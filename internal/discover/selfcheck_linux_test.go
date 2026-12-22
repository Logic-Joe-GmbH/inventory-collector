package discover

import (
	"io/fs"
	"strings"
	"syscall"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

type checkFS struct {
	fsaccess.FS
	meta    map[string]fsaccess.Info
	entries map[string][]string
}

func (f checkFS) Stat(p string) (fsaccess.Info, error) {
	st, ok := f.meta[p]
	if !ok {
		return st, fs.ErrNotExist
	}
	return st, nil
}
func (f checkFS) ReadDir(p string) ([]string, error) { return f.entries[p], nil }

func baseline() (evidence, checkFS) {
	files := checkFS{meta: map[string]fsaccess.Info{}, entries: map[string][]string{"/run": {"systemd"}, "/run/systemd": {"incoming"}}}
	m := `1 0 0:1 / / ro - ext4 root rw
2 1 0:1 / /run rw shared:4 - tmpfs host rw
3 2 0:8 / /run/docker rw - tmpfs host rw
4 1 0:1 / /run ro - ext4 root rw
5 1 0:1 / /tmp ro - tmpfs t rw
6 1 0:1 / /var/tmp rw - tmpfs t ro
7 1 0:1 / /dev/shm ro - tmpfs t ro
8 1 0:1 / /dev/mqueue ro - tmpfs t ro
9 1 0:1 /out /var/lib/inventory-collector-discovery rw - ext4 root rw
10 1 0:1 / /proc rw - proc proc rw
11 1 0:1 / /dev/pts rw - devpts d rw
12 1 0:1 / /dev/hugepages rw - hugetlbfs h rw
`
	for _, name := range []string{"/", "/run", "/run/systemd", "/run/systemd/incoming", "/tmp", "/var/tmp", "/dev/shm", "/dev/mqueue", Output, "/proc", "/dev/pts", "/dev/hugepages"} {
		files.meta[name] = fsaccess.Info{Dev: 1, IsDir: true, Mode: fs.ModeDir | 0750, UID: 20, GID: 21}
	}
	return evidence{status: `Uid: 20 20 20 20
Gid: 21 21 21 21
Groups: 21 22
CapEff: 0000000000000004
CapPrm: 0000000000000004
CapBnd: 0000000000000004
CapAmb: 0000000000000004
NoNewPrivs: 1
Seccomp: 2
`, mounts: m, cgroup: "0::/self\n", accounts: fsaccess.Accounts{UID: 20, GID: 21, ListGID: 22}, journal: true, connect: syscall.EPERM, huge: syscall.EACCES, sockets: [3]error{syscall.EAFNOSUPPORT, syscall.EAFNOSUPPORT, syscall.EAFNOSUPPORT}, files: files}, files
}

func TestProof249And255(t *testing.T) {
	for _, version := range []string{"249", "255"} {
		e, f := baseline()
		if version == "255" {
			e.mounts += "13 1 0:1 / /sys/fs/cgroup/self/memory.pressure rw - cgroup2 c rw\n"
			f.meta["/sys/fs/cgroup/self/memory.pressure"] = fsaccess.Info{Dev: 1}
		}
		if p := e.verify(); p.Reason != "" || !p.SafeOutput {
			t.Fatal(version, p)
		}
		if version == "255" {
			e.cgroup = "0::/other"
			if e.verify().Reason != Writable {
				t.Error("wrong cgroup")
			}
		}
	}
}
func TestIdentityAndSockets(t *testing.T) {
	e, _ := baseline()
	for line := range strings.SplitSeq(strings.TrimSpace(e.status), "\n") {
		for _, wrong := range []string{"", line + " 0", line + "\n" + line} {
			x := e
			x.status = strings.Replace(x.status, line, wrong, 1)
			if x.verify().Reason != CheckFailed {
				t.Error(line, wrong)
			}
		}
	}
	for i := range e.sockets {
		x := e
		x.sockets[i] = nil
		if x.verify().Reason != CheckFailed {
			t.Error("socket", i)
		}
	}
	for _, change := range []func(*evidence){func(x *evidence) { x.journal = false }, func(x *evidence) { x.connect = syscall.EISCONN }, func(x *evidence) { x.accounts.UID = 0 }, func(x *evidence) { x.accounts.ListGID = 0 }} {
		x := e
		change(&x)
		if x.verify().Reason != CheckFailed {
			t.Fatal("missing proof")
		}
	}
}
func TestVisibilityAndWritableMounts(t *testing.T) {
	e, _ := baseline()
	for _, tc := range []struct{ from, to, reason string }{
		{"4 1", "4 77", CheckFailed}, {"4 1", "4 4", CheckFailed}, {"0:1 / /run ro", "0:2 / /run ro", CheckFailed},
		{"/tmp ro", "/tmp ro master:1", CheckFailed}, {"/tmp ro", "/tmp ro shared:1", CheckFailed}, {"/tmp ro", "/tmp ro propagate_from:2", CheckFailed},
		{"/tmp ro", "/tmp rw", Writable}, {"/run ro", "/run rw", Writable}, {"- proc ", "- ext4 ", Writable}, {"- devpts ", "- tmpfs ", Writable}, {"- hugetlbfs ", "- tmpfs ", Writable},
		{Output + " rw", Output + " ro", CheckFailed}, {"/tmp ro - tmpfs", "/tmp ro - ext4", CheckFailed},
	} {
		x := e
		x.mounts = strings.Replace(e.mounts, tc.from, tc.to, 1)
		if p := x.verify(); p.Reason != tc.reason {
			t.Errorf("%+v => %+v", tc, p)
		}
	}
	e.huge = nil
	if e.verify().Reason != Writable {
		t.Fatal("writable hugepages")
	}
	e.mounts += "14 9 0:1 / " + Output + "/nested ro - ext4 t rw\n"
	if e.verify().SafeOutput {
		t.Fatal("nested mount")
	}
	for _, p := range []string{"/run", "/run/systemd", "/run/systemd/incoming", "/tmp", "/var/tmp", "/dev/shm", "/dev/mqueue", Output} {
		x, f := baseline()
		f.entries[p] = append(f.entries[p], "unexpected")
		if x.verify().Reason == "" {
			t.Error(p)
		}
		delete(f.meta, p)
		if x.verify().Reason == "" {
			t.Error("missing", p)
		}
	}
	for _, change := range []func(*fsaccess.Info){func(i *fsaccess.Info) { i.GID++ }, func(i *fsaccess.Info) { i.UID++ }, func(i *fsaccess.Info) { i.Mode |= 2 }} {
		x, f := baseline()
		st := f.meta[Output]
		change(&st)
		f.meta[Output] = st
		if x.verify().SafeOutput {
			t.Error("wrong output owner or mode")
		}
	}
}
