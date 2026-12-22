package fsaccess

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPinnedReopen(t *testing.T) {
	f := setup(t)
	p := f.dir + "/parent"
	put(t, p+"/file", "before")
	put(t, f.dir+"/sibling/bait", "NEVER")
	// Exchange just before rebinding. The metadata handle must still name
	// the original inode; the subsequent walk check must reject the swap.
	f.policy.Trace = func(op, name string) {
		if op == "reopen" && name == p {
			must(t, os.Rename(p, p+".old"))
			must(t, os.Symlink("sibling", p))
		}
	}
	r := f.host(t)
	w := &walk{Root: r}
	defer w.clear()
	n, err := w.backing(p)
	must(t, err)
	_, err = n.dir.Lstat("file")
	must(t, err)
	want(t, w.verify(), ErrChanged)
}

func TestReadCadence(t *testing.T) {
	for _, trigger := range []string{"bytes", "time", "eof", "close"} {
		t.Run(trigger, func(t *testing.T) {
			f := setup(t)
			p := f.dir + "/file"
			put(t, p, "payload")
			r := f.host(t)
			value, err := WithFile(r, p, func(file File) (string, error) {
				b := make([]byte, 1)
				before := r.Stats().MountInfo
				_, err := file.ReadAt(b, 0)
				must(t, err)
				if r.Stats().MountInfo != before+3 {
					t.Fatal("first read not checked once")
				}
				for i := 0; i < 100; i++ {
					_, err := file.ReadAt(b, 0)
					must(t, err)
				}
				if r.Stats().MountInfo != before+3 {
					t.Fatal("verified on small random reads")
				}
				f.tables[1] += "123 1 0:3 / " + p + " rw - tmpfs tmpfs rw\n"
				switch trigger {
				case "bytes":
					file.(*checkedFile).bytes = verifyBytes - 1
					_, err = file.Read(b)
				case "time":
					file.(*checkedFile).checked = time.Now().Add(-time.Second)
					_, err = file.Read(b)
				case "eof":
					_, err = file.ReadAt(b, 7)
				case "close":
					return "do not retain", nil
				}
				want(t, err, ErrMountChanged)
				return "do not retain", nil
			})
			want(t, err, ErrMountChanged)
			if value != "" {
				t.Fatal("published incomplete read")
			}
			want(t, r.Check(), ErrMountChanged)
		})
	}
}

func TestClosePoisonsRoot(t *testing.T) {
	f := setup(t)
	p, other := f.dir+"/file", f.dir+"/other"
	put(t, p, "original")
	put(t, other, "unchanged")
	r := f.host(t)
	file, err := r.Open(p)
	must(t, err)
	must(t, os.Rename(p, p+".old"))
	want(t, file.Close(), ErrChanged)
	// Undo the change. Only the failed close can invalidate other reads.
	must(t, os.Rename(p+".old", p))
	want(t, r.Check(), ErrChanged)
	_, err = r.Open(other)
	want(t, err, ErrChanged)
	_, err = r.Stat(other)
	want(t, err, ErrChanged)
	_, err = r.StatFS(other)
	want(t, err, ErrChanged)
	_, err = r.ReadDir(f.dir)
	want(t, err, ErrChanged)
	want(t, r.Close(), ErrChanged)
}

func TestProofFailures(t *testing.T) {
	for _, tc := range []struct{ cause, want error }{
		{os.ErrNotExist, ErrEmptyRoot}, {os.ErrPermission, ErrUnreadable}, {io.ErrUnexpectedEOF, ErrUnreadable},
		{ErrMountSkipped, ErrMountSkipped}, {ErrWrongRoot, ErrWrongRoot}, {ErrChanged, ErrChanged},
	} {
		got := proofError(fmt.Errorf("private path: %w", tc.cause))
		if got != tc.want || errors.Is(got, os.ErrNotExist) {
			t.Fatal("unsanitized proof error", got)
		}
	}
}

func TestAuditAttempts(t *testing.T) {
	f := setup(t)
	f.policy.Allow = func(p string) bool { return p != f.dir+"/other" }
	r := f.host(t)
	before := r.Stats()
	for _, name := range []string{f.dir + "/.env", "/proc/self/environ", f.dir + "/other"} {
		_, err := r.Open(name)
		want(t, err, ErrDenied)
		if !slices.Contains(f.events, "deny "+name) {
			t.Fatal("missing denial", name)
		}
	}
	_, err := f.policy.ReadProc(1, "cmdline", 4096)
	want(t, err, ErrDenied)
	_, err = f.policy.ReadProc(1, "stat", 65536)
	must(t, err)
	_, err = r.ReadDir(f.dir)
	must(t, err)
	for _, e := range []string{"anchor /", "reopen /", "lstat /", "reopen " + f.dir, "deny /proc/1/cmdline", "proc /proc/1/stat"} {
		if !slices.Contains(f.events, e) {
			t.Fatal("missing", e)
		}
	}
	after := r.Stats()
	if after.MountInfo <= before.MountInfo || after.FDInfo <= before.FDInfo || after.Lstat <= before.Lstat || after.Fstat <= before.Fstat {
		t.Fatal("verification not counted", after)
	}
}

func TestUnrelatedMount(t *testing.T) {
	f := setup(t)
	r := f.host(t)
	put(t, f.dir+"/file", "ok")
	read(t, r, f.dir+"/file", "ok")
	old := f.tables[1]
	f.tables[1] += "120 1 0:1 / " + f.dir + "-other rw shared:3 - tmpfs tmpfs rw\n"
	read(t, r, f.dir+"/file", "ok")
	must(t, r.Check())
	if r.Stats().UnrelatedChanges != 1 || r.host.at(f.dir+"-other").ID != 120 {
		t.Fatal("did not adopt updated table exactly once")
	}
	f.tables[1] = old
	must(t, r.Check())
	if r.Stats().UnrelatedChanges != 2 {
		t.Fatal("unmount not counted")
	}
}

func TestAmbiguousHostAlias(t *testing.T) {
	f := setup(t)
	f.tables[1] += "123 1 0:145 / /srv/image ro - tmpfs tmpfs ro\n"
	f.tables[42] = "99 1 0:145 / / ro - tmpfs tmpfs ro\n"
	r := &Root{snapshot: snapshot{pid: 42, load: f.load}, policy: f.policy}
	must(t, r.refresh(true))
	m := r.process.at("/")
	base, err := r.source(m)
	must(t, err)
	r.track(base)
	r.sources = map[Mount]string{m: base}
	must(t, r.current())
	// Outside the tracked subtree, but a second source for the same root.
	f.tables[1] += "124 1 0:145 / /srv/alias ro - tmpfs tmpfs ro\n"
	want(t, r.current(), ErrMountChanged)
	if r.Stats().UnrelatedChanges != 0 {
		t.Fatal("ambiguous source counted as unrelated")
	}
}

func TestMountScope(t *testing.T) {
	for _, p := range []string{"/srv", "/srv/image", "/srv/image/child"} {
		row := "9 1 8:1 / " + p + " ro shared:7 - ext4 block ro\n"
		base := "1 0 8:2 / / ro - ext4 root ro\n"
		old, err := parseTable([]byte(base + row))
		must(t, err)
		s := snapshot{}
		s.track("/srv/image")
		for _, change := range [][2]string{
			{row, ""}, {"9 1", "9 2"}, {"8:1", "8:3"}, {" / ", " /sub "}, {"shared:7", "shared:8"},
			{"ro", "rw"}, {"ext4", "xfs"}, {"9 1", "10 1"},
		} {
			modified := strings.Replace(row, change[0], change[1], 1)
			next, err := parseTable([]byte(base + modified))
			must(t, err)
			affected := p != "/srv/image/child"
			if s.affected(old, next, false) != affected || s.affected(next, old, false) != affected {
				t.Fatalf("missed %v at %s", change, p)
			}
		}
	}
}

func TestNewChildMountDuringDescent(t *testing.T) {
	f := setup(t)
	dir := f.dir + "/app"
	put(t, dir+"/manifest", "data")
	f.policy.Trace = func(op, p string) {
		if op == "dir" && p == dir && !strings.Contains(f.tables[0], dir+"/new ") {
			f.tables[0] += "123 1 0:3 / " + dir + "/new rw - tmpfs tmpfs rw\n"
		}
	}
	r := f.host(t)
	_, err := r.ReadDir(dir)
	must(t, err)
	_, err = r.ReadDir(dir + "/new")
	want(t, err, ErrMountSkipped)
}

func TestHardlinkPolicy(t *testing.T) {
	f := setup(t)
	put(t, f.dir+"/private", "NEVER")
	p := f.dir + "/manifest"
	must(t, os.Link(f.dir+"/private", p))
	_, err := f.host(t).Open(p)
	want(t, err, ErrHardlink)
	if slices.Contains(f.events, "open "+p) {
		t.Fatal("hard link opened before authorization")
	}
	f.policy.AllowHardlinks = true
	r := f.host(t)
	info, err := WithFile(r, p, func(file File) (Info, error) { return file.Info(), nil })
	must(t, err)
	if info.Nlink != 2 || info.Size != 5 || info.Ino == 0 {
		t.Fatal("no checked metadata")
	}
}

func TestOpeningErrors(t *testing.T) {
	for _, code := range []error{syscall.EACCES, syscall.EPERM, syscall.EMFILE, syscall.ENFILE} {
		expected := ErrUnreadable
		if code == syscall.EMFILE || code == syscall.ENFILE {
			expected = ErrDescriptors
		}
		want(t, accessError(&os.PathError{Op: "open", Err: code}), expected)
	}
	f := setup(t)
	must(t, os.Symlink("bad\nname", f.dir+"/link"))
	_, err := f.host(t).Open(f.dir + "/link")
	want(t, err, ErrDenied)
}

func TestFinalDotDenied(t *testing.T) {
	f := setup(t)
	link := f.dir + "/alias"
	must(t, os.Symlink(".", link))
	f.policy.Allow = func(p string) bool { return p == link }
	_, err := f.host(t).ReadDir(link)
	want(t, err, ErrDenied)
}

func TestStackedMounts(t *testing.T) {
	f := setup(t)
	for _, pid := range []int{0, 1} {
		f.tables[pid] += "123 1 0:3 / /srv ro - tmpfs tmpfs ro\n124 1 0:4 / /srv ro - tmpfs tmpfs ro\n"
	}
	r := f.host(t)
	_, err := r.expected("/srv/file")
	want(t, err, ErrMountSkipped)
}

func TestHostOnlyMount(t *testing.T) {
	f := setup(t)
	for _, pid := range []int{0, 1} {
		f.tables[pid] += "123 1 0:3 / /srv ro - tmpfs tmpfs ro\n"
	}
	r := f.host(t)
	r.pid = 42
	r.process, _ = parseTable([]byte(f.tables[42]))
	f.events = nil
	_, err := r.ReadDir("/srv")
	want(t, err, ErrMountSkipped)
	if slices.Contains(f.events, "lstat /srv") {
		t.Fatal("touched host-only mount inside the container")
	}
}

func TestInvalidNamesAndCounts(t *testing.T) {
	f := setup(t)
	for _, name := range []string{"good", "other", "bad\nname", "\xff"} {
		put(t, path.Join(f.dir, name), "data")
	}
	r := f.host(t)
	names, err := r.ReadDir(f.dir)
	must(t, err)
	if !slices.Equal(names, []string{"good", "other"}) || r.Stats().InvalidNames != 2 {
		t.Fatal("invalid names not counted individually", names, r.Stats())
	}
	dir, err := os.Open(f.dir)
	must(t, err)
	defer dir.Close()
	names, dropped, err := r.names(dir, f.dir, 1)
	must(t, err)
	if len(names) != 1 || dropped.Count != 1 || dropped.AtLeast || !errors.Is(dropped, ErrTooLarge) {
		t.Fatal("missing truncation count", dropped)
	}
}

func TestFalseBtrfsType(t *testing.T) {
	f := setup(t)
	// The root of the pinned Go image is overlay, not btrfs.
	for _, pid := range []int{0, 1} {
		f.tables[pid] = strings.Replace(f.tables[pid], "ext4", "btrfs", 1)
	}
	_, err := newRoot(0, f.policy, nil, f.load)
	want(t, err, ErrMountSkipped)
}

func TestBtrfsSubvolume(t *testing.T) {
	if os.Getenv("N0F_BTRFS") != "1" {
		t.Skip("requires private btrfs image")
	}
	raw, err := liveTable(0)
	must(t, err)
	row := strings.Fields(findRow(t, raw, "/srv/btrfs"))
	if row[3] != "/reader" {
		t.Fatal("expected subvolume mount")
	}
	row[0], row[4] = "7000", "/"
	load := func(pid int) ([]byte, error) {
		if pid == 42 {
			return []byte(strings.Join(row, " ") + "\n"), nil
		}
		return liveTable(pid)
	}
	r, err := newRoot(42, testPolicy(), func(files FS) (bool, error) {
		b, err := ReadLimited(files, "/etc/os-release", 256)
		return string(b) == "ID=test\n", err
	}, load)
	must(t, err)
	read(t, r, "/marker", "btrfs")
	info, err := r.Stat("/marker")
	must(t, err)
	m := r.self.at("/srv/btrfs")
	if m.Type != "btrfs" || r.Stats().Fstatfs == 0 {
		t.Fatal("missing filesystem proof")
	}
	t.Logf("mount=%d type=%s mountDevice=%d fileDevice=%d fstatfs=%d", m.ID, m.Type, m.Device, info.Dev, r.Stats().Fstatfs)
	must(t, r.Close())
}
