package fsaccess

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func want(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got %v, want %v", err, target)
	}
}

func put(t *testing.T, p, data string) {
	t.Helper()
	must(t, os.MkdirAll(path.Dir(p), 0755))
	must(t, os.WriteFile(p, []byte(data), 0644))
}

func testPolicy() Policy {
	return Policy{
		Allow:        func(string) bool { return true },
		LocalOverlay: func(m Mount) bool { return m.Point == "/" },
		CheckProcess: func() error { return nil },
	}
}

func read(t *testing.T, r FS, p, expected string) {
	t.Helper()
	b, err := ReadLimited(r, p, 4096)
	must(t, err)
	if string(b) != expected {
		t.Fatal("unexpected data")
	}
}

func TestHostReader(t *testing.T) {
	dir := t.TempDir()
	put(t, dir+"/manifest", "data")
	policy := testPolicy()
	policy.Allow = func(p string) bool { return p == dir || p == dir+"/manifest" }
	root, err := NewHost(policy)
	must(t, err)
	read(t, root, dir+"/manifest", "data")
	names, err := root.ReadDir(dir)
	must(t, err)
	if !slices.Equal(names, []string{"manifest"}) {
		t.Fatal("unexpected directory")
	}
	_, err = root.StatFS(dir)
	must(t, err)
	_, err = root.Open("/outside")
	want(t, err, ErrDenied)
	must(t, root.Close())
	_, err = root.Stat(dir)
	want(t, err, ErrUnreadable)
}

// Synthetic mount namespaces, real descriptors throughout. The test
// container's root mount provides the device and ID for the private view.
type fixture struct {
	dir    string
	tables map[int]string
	policy Policy
	events []string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	raw, err := liveTable(0)
	must(t, err)
	tab, err := parseTable(raw)
	must(t, err)
	m := tab.at("/")
	dev := fmt.Sprintf("%d:%d", m.Device>>8&4095, m.Device&255|m.Device>>12&^255)
	row := func(id uint64, root, p string) string {
		return fmt.Sprintf("%d 1 %s %s %s ro - ext4 local rw\n", id, dev, root, p)
	}
	f := &fixture{dir: dir, policy: testPolicy(), tables: map[int]string{
		0:  row(m.ID, "/", "/"),
		1:  row(1000001, "/", "/"),
		42: row(77, "/image", "/"),
	}}
	f.policy.Trace = func(op, p string) { f.events = append(f.events, op+" "+p) }
	return f
}

func (f *fixture) load(pid int) ([]byte, error) {
	return []byte(f.tables[pid]), nil
}

func (f *fixture) host(t *testing.T) *Root {
	t.Helper()
	r, err := newRoot(0, f.policy, nil, f.load)
	must(t, err)
	t.Cleanup(func() { r.Close() })
	return r
}

func TestDpkgListTarget(t *testing.T) {
	const dir = "/var/lib/dpkg/info/"
	f := setup(t)
	put(t, f.dir+dir+"passwd.list", "/usr/bin/passwd\n")
	put(t, f.dir+"/etc/passwd", "BAIT")
	put(t, f.dir+"/etc/passwd.list", "BAIT")
	must(t, os.Symlink("/etc/passwd", f.dir+dir+"shadow.list"))
	must(t, os.Symlink("/etc/passwd.list", f.dir+dir+"credentials.list"))
	r := f.host(t)
	// Pin the private image at a different physical path, as for a container.
	initial := &walk{Root: r}
	base, err := initial.backing(f.dir)
	must(t, err)
	r.base = base
	r.pins = append(r.pins, initial.nodes...)
	read(t, r, dir+"passwd.list", "/usr/bin/passwd\n")
	for _, file := range []string{"/etc/passwd", "/etc/passwd.list", dir + "shadow.list", dir + "credentials.list"} {
		_, err := ReadLimited(r, file, 256)
		want(t, err, ErrDenied)
	}
	for _, event := range f.events {
		if strings.HasPrefix(event, "open "+f.dir+"/etc/") {
			t.Fatal("opened credential target")
		}
	}
}

func TestDescriptorID(t *testing.T) {
	f := setup(t)
	fields := strings.Fields(f.tables[0])
	fields[0] = "4000000000"
	f.tables[0] = strings.Join(fields, " ") + "\n"
	_, err := newRoot(0, f.policy, nil, f.load)
	want(t, err, ErrMountSkipped)
}

func TestReusedMountID(t *testing.T) {
	for _, pid := range []int{0, 1} {
		f := setup(t)
		put(t, f.dir+"/file", "before")
		r := f.host(t)
		file, err := r.Open(f.dir + "/file")
		must(t, err)
		f.tables[pid] = strings.Replace(f.tables[pid], "local", "replacement", 1)
		b, err := io.ReadAll(file)
		want(t, err, ErrMountChanged)
		if len(b) != 0 {
			t.Fatal("read after replacement")
		}
		want(t, file.Close(), ErrMountChanged)
	}
}

func TestLateAndMissingMount(t *testing.T) {
	f := setup(t)
	extra := "88 1 0:145 / /srv/image ro - tmpfs tmpfs ro\n"
	f.tables[1] += extra
	f.tables[42] = "99 1 0:145 / / ro - tmpfs tmpfs ro\n"
	_, err := newRoot(42, f.policy, func(FS) (bool, error) {
		t.Fatal("must not probe a late root")
		return true, nil
	}, f.load)
	want(t, err, ErrMountSkipped)
	if len(f.events) != 0 {
		t.Fatal("touched a path")
	}
	delete(f.tables, 0)
	_, err = newRoot(0, f.policy, nil, f.load)
	want(t, err, ErrUnreadable)

	f = setup(t)
	r := f.host(t)
	f.tables[1] += extra
	_, err = r.ReadDir("/srv/image")
	want(t, err, ErrMountChanged)
}

func TestNoPathOnRemoteMount(t *testing.T) {
	for _, p := range []string{"/home", "/srv"} {
		for _, kind := range []string{"autofs", "nfs", "nfs4", "cifs", "smb3", "fuse.sshfs", "ceph", "glusterfs", "unknown"} {
			for _, pid := range []int{0, 1} {
				f := setup(t)
				f.tables[pid] += "4000000000 1 0:300 / " + p + " rw - " + kind + " remote rw\n"
				r := f.host(t)
				f.events = nil
				_, err := r.ReadDir(p)
				want(t, err, ErrMountSkipped)
				_, err = r.StatFS(p)
				want(t, err, ErrMountSkipped)
				_, err = r.Open(p + "/app/manifest")
				want(t, err, ErrMountSkipped)
				if !slices.Equal(f.events, []string{"deny " + p, "deny " + p, "deny " + p + "/app/manifest"}) {
					t.Fatalf("%s %s: %v", kind, p, f.events)
				}
			}
		}
	}
	f := setup(t)
	f.tables[1] = strings.Replace(f.tables[1], "ext4", "autofs", 1)
	_, err := newRoot(0, f.policy, nil, f.load)
	want(t, err, ErrMountSkipped)
	if len(f.events) != 0 {
		t.Fatal("opened remote anchor")
	}
}

func TestSwapComponent(t *testing.T) {
	for _, leaf := range []bool{false, true} {
		f := setup(t)
		name := f.dir + "/app/manifest"
		put(t, name, "real")
		put(t, f.dir+"/bait/manifest", "NEVER")
		f.policy.Trace = func(op, p string) {
			if op != "open" || p != name {
				return
			}
			src, bait := path.Dir(name), f.dir+"/bait"
			if leaf {
				src, bait = name, bait+"/manifest"
			}
			must(t, os.Rename(src, src+".old"))
			must(t, os.Symlink(bait, src))
		}
		_, err := f.host(t).Open(name)
		want(t, err, ErrChanged)
	}
}

func TestFixedLinkSuffix(t *testing.T) {
	f := setup(t)
	put(t, f.dir+"/usr/lib/installed", "data")
	for name, target := range map[string]string{
		"lib": "usr/lib", "chain": "./lib", "broken": "usr/gone",
		"nested": "broken/lib", "outer": "chain/missing", "loop": "loop",
		"escape": "/../outside", "blocked": "usr/.ssh",
	} {
		must(t, os.Symlink(target, f.dir+"/"+name))
	}
	r := f.host(t)
	read(t, r, f.dir+"/chain/installed", "data")
	for _, name := range []string{"lib/apk/db/installed", "chain/absent"} {
		_, err := r.Stat(f.dir + "/" + name)
		want(t, err, os.ErrNotExist)
	}
	for _, name := range []string{"broken", "broken/file", "nested/file", "outer/file"} {
		_, err := r.Stat(f.dir + "/" + name)
		want(t, err, ErrUnreadable)
	}
	for name, expected := range map[string]error{"loop": ErrLinks, "escape": ErrEscape, "blocked": ErrDenied} {
		_, err := r.Stat(f.dir + "/" + name + "/file")
		want(t, err, expected)
	}
}

func TestFixedHiddenLocations(t *testing.T) {
	f := setup(t)
	r := f.host(t)
	for i, target := range []string{"/tmp", "/var/tmp", "/run", "/var/run", "/dev/shm"} {
		link := f.dir + "/fixed-" + strconv.Itoa(i)
		must(t, os.Symlink(target, link))
		_, err := r.Stat(link + "/absent-collector-test")
		want(t, err, ErrMountSkipped)
	}
	_, err := r.Stat("/tmp/" + path.Base(f.dir) + "-absent")
	want(t, err, ErrMountSkipped)
}

func TestLinksLimit(t *testing.T) {
	f := setup(t)
	r := f.host(t)
	put(t, f.dir+"/0", "target")
	for i := 1; i <= 41; i++ {
		must(t, os.Symlink(strconv.Itoa(i-1), f.dir+"/"+strconv.Itoa(i)))
	}
	read(t, r, f.dir+"/40", "target")
	_, err := r.Open(f.dir + "/41")
	want(t, err, ErrLinks)
	must(t, os.Symlink("loop", f.dir+"/loop"))
	_, err = r.Open(f.dir + "/loop")
	want(t, err, ErrLinks)
	must(t, os.Symlink("/../outside", f.dir+"/out"))
	_, err = r.Open(f.dir + "/out")
	want(t, err, ErrEscape)
	must(t, os.Symlink("/proc/self/root", f.dir+"/magic"))
	_, err = r.Open(f.dir + "/magic")
	want(t, err, ErrDenied)
}

func TestSpecialFiles(t *testing.T) {
	f := setup(t)
	must(t, syscall.Mkfifo(f.dir+"/pipe", 0600))
	r := f.host(t)
	_, err := r.Open(f.dir + "/pipe")
	want(t, err, ErrNotRegular)
	// /dev is a real separate tmpfs in the Go container.
	live := testPolicy()
	live.Trace = f.policy.Trace
	host, err := NewHost(live)
	must(t, err)
	defer host.Close()
	_, err = host.Open("/dev/null")
	want(t, err, ErrNotRegular)
	for _, e := range f.events {
		if strings.HasPrefix(e, "open ") {
			t.Fatal("opened special file")
		}
	}
}

func TestBaitAccessLog(t *testing.T) {
	f := setup(t)
	r := f.host(t)
	for _, name := range []string{
		".env", ".Env.local", "secret.key", "credentials.db", "wp-config-dev.php", "LocalConfiguration.php",
		"settings.php", "env.php", "configuration.php", ".npmrc", ".yarnrc.yml", "auth.json", ".pypirc", "pip.conf", ".netrc",
	} {
		put(t, f.dir+"/"+name, "NEVER")
		must(t, os.Symlink(name, f.dir+"/alias-"+name))
		for _, p := range []string{f.dir + "/" + name, f.dir + "/alias-" + name} {
			_, err := r.Open(p)
			want(t, err, ErrDenied)
		}
	}
	probe := func(p string, limit int64) ([]byte, error) {
		f.policy.Trace("open", p)
		return readKernel(f.dir+p, limit)
	}
	for _, name := range []string{"cmdline", "environ", "root", "exe", "cwd", "fd/1", "mem", "maps", "fdinfo/1", "../stat"} {
		put(t, f.dir+"/proc/42/"+name, "NEVER")
		_, err := f.policy.readProc(42, name, 32, probe)
		want(t, err, ErrDenied)
		_, err = r.Open("/proc/42/" + name)
		want(t, err, ErrDenied)
	}
	put(t, f.dir+"/proc/42/stat", "allowed")
	b, err := f.policy.readProc(42, "stat", 32, probe)
	must(t, err)
	if string(b) != "allowed" {
		t.Fatal("proc positive control")
	}
	put(t, f.dir+"/ok", "good")
	read(t, r, f.dir+"/ok", "good")
	var opened []string
	for _, e := range f.events {
		if strings.HasPrefix(e, "open ") {
			opened = append(opened, e)
		}
	}
	if !slices.Equal(opened, []string{"open /proc/42/stat", "open " + f.dir + "/ok"}) {
		t.Fatal("unexpected opening attempts", opened)
	}
}

func TestBadMountInfo(t *testing.T) {
	valid := "1 0 0:1 / / rw - tmpfs tmpfs rw\n"
	for _, data := range []string{"", valid + valid, valid[:len(valid)-1], strings.Replace(valid, "0:1", "a:1", 1),
		valid + strings.Repeat("x", maxTable)} {
		if _, err := parseTable([]byte(data)); err == nil {
			t.Fatal("accepted invalid mountinfo")
		}
	}
	tab, err := parseTable([]byte(valid + "2 1 0:2 / /with\\040space rw - tmpfs tmpfs rw\n"))
	must(t, err)
	if tab.at("/with space/sub").ID != 2 {
		t.Fatal("escaped component")
	}
}

func TestSourcesAndShadowing(t *testing.T) {
	raw := "1 0 8:1 / / ro - ext4 local ro\n" +
		"2 1 8:1 /volumes /srv/data ro - ext4 local ro\n" +
		"3 1 0:7 / /srv/image ro - overlay overlay ro\n"
	tab, err := parseTable([]byte(raw))
	must(t, err)
	r := &Root{snapshot: snapshot{host: tab}}
	m := Mount{1, 2049, "/volumes/app", "/app", "ext4"} // 8:1
	_, err = r.source(m)
	want(t, err, ErrMountSkipped)
	r.policy.Volume = func(logical, host string) bool { return logical == "/app" && host == "/srv/data/app" }
	if p, err := r.source(m); err != nil || p != "/srv/data/app" {
		t.Fatal("wrong volume", p, err)
	}
	m = Mount{42, 7, "/", "/", "overlay"}
	_, err = r.source(m)
	want(t, err, ErrMountSkipped)
	r.policy.LocalOverlay = func(m Mount) bool { return m.Point == "/srv/image" }
	if p, err := r.source(m); err != nil || p != "/srv/image" {
		t.Fatal("wrong overlay", p, err)
	}
	m.Root = "/chroot"
	_, err = r.source(m)
	want(t, err, ErrWrongRoot)
	m.Root = "/"
	r.host, err = parseTable([]byte(raw + "4 1 0:7 / /srv/duplicate ro - overlay overlay ro\n"))
	must(t, err)
	_, err = r.source(m)
	want(t, err, ErrWrongRoot)
}

func TestListedLinkExistenceOnly(t *testing.T) {
	f := setup(t)
	link := f.dir + "/item"
	f.policy.Listed = func(p string) bool { return p == link }
	f.policy.Allow = f.policy.Listed
	for _, pid := range []int{0, 1} {
		f.tables[pid] += "4000000000 1 0:300 / /remote rw - nfs4 remote rw\n"
	}
	put(t, f.dir+"/other", "unread")
	r := f.host(t)
	for _, tc := range []struct {
		dest string
		err  error
		stat bool
	}{
		{f.dir + "/other", ErrDenied, true},
		{f.dir + "/absent", os.ErrNotExist, true},
		{f.dir + "/.env", ErrDenied, false},
		{"/remote", ErrMountSkipped, false},
	} {
		dest := tc.dest
		if path.Dir(dest) == f.dir {
			dest = path.Base(dest)
		}
		must(t, os.Symlink(dest, link))
		f.events = nil
		_, err := r.Open(link)
		want(t, err, ErrListedLink)
		want(t, err, tc.err)
		if slices.Contains(f.events, "lstat "+tc.dest) != tc.stat || slices.Contains(f.events, "open "+tc.dest) ||
			slices.Contains(f.events, "dir "+tc.dest) {
			t.Fatal("unexpected target access")
		}
		must(t, os.Remove(link))
	}
	must(t, r.Close())
}

func TestMatchedRemoteStillDenied(t *testing.T) {
	for _, p := range []string{"/home", "/srv"} {
		for _, kind := range []string{"autofs", "nfs4"} {
			f := setup(t)
			for _, pid := range []int{0, 1} {
				f.tables[pid] += "4000000000 1 0:300 / " + p + " rw - " + kind + " remote rw\n"
			}
			r := f.host(t)
			f.events = nil
			_, err := r.StatFS(p)
			want(t, err, ErrMountSkipped)
			_, err = r.ReadDir(p)
			want(t, err, ErrMountSkipped)
			if !slices.Equal(f.events, []string{"deny " + p, "deny " + p}) {
				t.Fatal("touched blocked path")
			}
		}
	}
}

func TestMountChangedDuringOpen(t *testing.T) {
	f := setup(t)
	put(t, f.dir+"/file", "before")
	f.policy.Trace = func(op, p string) {
		if op == "open" {
			f.tables[1] += "123 1 0:3 / " + p + " rw - tmpfs tmpfs rw\n"
		}
	}
	_, err := f.host(t).Open(f.dir + "/file")
	want(t, err, ErrMountChanged)
}

func TestResolvedAllowList(t *testing.T) {
	f := setup(t)
	put(t, f.dir+"/bait", "NEVER")
	must(t, os.Symlink("bait", f.dir+"/manifest"))
	f.policy.Allow = func(p string) bool { return p == f.dir+"/manifest" }
	_, err := f.host(t).Open(f.dir + "/manifest")
	want(t, err, ErrDenied)
	if slices.Contains(f.events, "open "+f.dir+"/bait") {
		t.Fatal("read outside policy")
	}
}

func TestLockfiles(t *testing.T) {
	for _, name := range []string{"yarn.lock", "bun.lock", "bun.lockb", "poetry.lock", "uv.lock", "Pipfile.lock",
		"requirements-dev.txt", "node_modules/.package-lock.json", "vendor/composer/installed.json"} {
		if !IsLockfileName(name) {
			t.Fatal(name)
		}
	}
	if IsLockfileName("installed.json") || IsLockfileName("requirements/evil.txt") {
		t.Fatal("overbroad lockfile permission")
	}
}

// Run only in the isolated mount fixture. PID 1 holds the original view,
// the probe has a private copy and /proc mounted with subset=pid.
func TestPrivateMounts(t *testing.T) {
	if os.Getenv("N0F_PROBE") != "1" {
		t.Skip("requires private tmpfs fixture")
	}
	status, err := readProc(os.Getpid(), "status", 65536)
	must(t, err)
	for _, field := range []string{"CapEff:", "CapBnd:", "CapAmb:"} {
		if !bytes.Contains(status, []byte(field+"\t0000000000000004")) {
			t.Fatal("unexpected capability", field)
		}
	}
	if os.Getuid() == 0 {
		t.Fatal("root")
	}
	r, err := NewHost(testPolicy())
	must(t, err)
	defer r.Close()
	if !bytes.Contains(r.self.raw, []byte("subset=pid")) {
		t.Fatal("missing proc restriction")
	}
	h, s := r.host.at("/srv/early"), r.self.at("/srv/early")
	if h.ID == s.ID || h.Type != "tmpfs" || s.Type != "tmpfs" {
		t.Fatal("expected separate mount IDs")
	}
	t.Logf("uid=%d caps=4 subset=pid host=%d self=%d", os.Getuid(), h.ID, s.ID)
	read(t, r, "/srv/early/marker", "early")
	_, err = r.StatFS("/srv/early")
	must(t, err)
	_, err = r.Open("/srv/late/marker")
	want(t, err, ErrMountSkipped)

	// A third process view is synthetic, built from the real tmpfs.
	row := strings.Fields(findRow(t, r.host.raw, "/srv/early"))
	row[0], row[4] = "7000", "/"
	process := strings.Join(row, " ") + "\n"
	vol := strings.Fields(findRow(t, r.host.raw, "/srv/volume"))
	vol[0], vol[4] = "7001", "/app"
	process += strings.Join(vol, " ") + "\n"
	load := func(pid int) ([]byte, error) {
		if pid == 42 {
			return []byte(process), nil
		}
		return liveTable(pid)
	}
	policy := testPolicy()
	policy.Volume = func(logical, host string) bool { return logical == "/app" && host == "/srv/volume" }
	prove := func(files FS) (bool, error) {
		data, err := ReadLimited(files, "/etc/os-release", 256)
		return string(data) == "ID=test\n", err
	}
	c, err := newRoot(42, policy, prove, load)
	must(t, err)
	read(t, c, "/absolute", "early")
	_, err = newRoot(42, policy, func(files FS) (bool, error) {
		_, err := files.Open("/missing")
		return false, err
	}, load)
	want(t, err, ErrEmptyRoot)
	read(t, c, "/through-volume", "volume")
	read(t, c, "/app/back", "early")
	c.policy.Volume = nil
	_, err = c.Open("/through-volume")
	want(t, err, ErrMountSkipped)
	process = strings.Replace(process, "7000", "8000", 1)
	want(t, c.Close(), ErrMountChanged)
	_, err = newRoot(42, policy, func(FS) (bool, error) { return false, nil }, load)
	want(t, err, ErrEmptyRoot)
}

func findRow(t *testing.T, data []byte, p string) string {
	t.Helper()
	for line := range strings.SplitSeq(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) >= 5 && fields[4] == p {
			return line
		}
	}
	t.Fatal("missing fixture")
	return ""
}
