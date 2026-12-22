package programs

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	admin  = "/etc/systemd/system"
	vendor = "/lib/systemd/system"
	start  = "[Service]\nExecStart="
	app    = "/opt/qzmark/daemon"
)

type entry struct {
	data, resolved string
	meta           fsaccess.Info
}

type stream struct {
	*strings.Reader
	*entry
}

func (s stream) Info() fsaccess.Info { return s.meta }
func (s stream) Resolved() string    { return s.resolved }
func (s stream) ReadAll(limit int64) ([]byte, error) {
	if s.meta.Size > limit {
		return nil, contract.ErrTooLarge
	}
	return []byte(s.data), nil
}

type fixture struct {
	contract.View
	files                map[string]*entry
	dirs                 map[string][]string
	opens                []string
	stats                []string
	remaining, reserved  int64
	closed, deny         string
	masked               string
	checksums, dataOpens int
	stop, race, badHash  bool
}

func setup(t *testing.T, hidden bool) (*fixture, contract.Input) {
	t.Helper()
	v := &fixture{files: map[string]*entry{}, dirs: map[string][]string{}, remaining: 256 << 20}
	names, err := identity.New(bytes.Repeat([]byte{7}, 32), identity.Options{NoNames: hidden, Homes: []string{"/opt/person"}})
	if err != nil {
		t.Fatal(err)
	}
	return v, contract.Input{Files: v, Budget: v, Names: names, Slot: identity.Host}
}

func (v *fixture) add(p, data string) *entry {
	e := &entry{data: data, resolved: p, meta: fsaccess.Info{
		Mode: 0755, Size: int64(len(data)), Dev: 11, Ino: uint64(len(v.files) + 1), Nlink: 1,
	}}
	v.files[p] = e
	return e
}

func (v *fixture) service(dir, name, data string) *entry {
	v.dirs[dir] = append(v.dirs[dir], name+".service")
	return v.add(dir+"/"+name+".service", data)
}

func (v *fixture) Active() bool             { return !v.stop }
func (v *fixture) ChecksumRemaining() int64 { return v.remaining }
func (v *fixture) Release(n int64)          { v.reserved -= n }
func (v *fixture) Reserve(n int64) bool {
	v.reserved += n
	return v.Active() && n >= 0 && v.reserved <= 128<<20
}

func (v *fixture) ReadDir(dir string) ([]string, error) {
	if v.deny == dir {
		return nil, contract.ErrDenied
	}
	list, ok := v.dirs[dir]
	if !ok {
		return nil, contract.ErrNotExist
	}
	return list, nil
}

func (v *fixture) Stat(p string) (fsaccess.Info, error) {
	v.stats = append(v.stats, p)
	if p == v.deny {
		return fsaccess.Info{}, contract.ErrDenied
	}
	if e := v.files[p]; e != nil {
		return e.meta, nil
	}
	return fsaccess.Info{}, contract.ErrNotExist
}

func (v *fixture) WithFile(p string, limits contract.Limits, read func(contract.File) error) error {
	v.opens = append(v.opens, p)
	if p == v.masked {
		return contract.ErrMasked
	}
	if p == v.deny {
		return contract.ErrDenied
	}
	e := v.files[p]
	if e == nil {
		return contract.ErrNotExist
	}
	if limits.Checksum {
		if v.remaining < e.meta.Size || v.race {
			return contract.ErrBudget
		}
		v.remaining -= e.meta.Size
		v.checksums++
	} else if limits.Read > 0 && !strings.HasSuffix(p, ".service") {
		v.dataOpens++
	}
	r := strings.NewReader(e.data)
	if limits.Read == 0 {
		r = strings.NewReader("")
	}
	err := read(stream{r, e})
	if p == v.closed || limits.Checksum && v.badHash {
		return contract.ErrUnreadable
	}
	return err
}

func TestUnitSyntax(t *testing.T) {
	v, _ := setup(t, false)
	for _, prefix := range []string{"", "-", "+", "!", "!!", ":", "@", "-@:+", "!!-:"} {
		p, status := unit("[Unit]\nDescription=qzmark\n[Service]\r\n ExecStart = "+prefix+app+"\r\n", v)
		if p != app || status != "read" {
			t.Fatal("prefix", prefix)
		}
	}
	for _, value := range []string{
		"", "relative", "/bin/sh -c qzmark", "/bin/bash", "/usr/bin/env", "$qzmark", "/opt/%i", "/opt/$VAR",
		"/opt/../bin/x", "/opt/a\\x20b", "//bin/x", "/bin/x\\ y", "++/bin/x", "+!/bin/x", "!!!/bin/x",
		"/bin/x\nExecStart=", "/bin/x\nExecStart=/bin/y", "/usr/bin/env /bin/x", "/bin/x%I --arg",
		"/a\nRootDirectory=/qzmark", "/a\nBindPaths=/qzmark", "/a\\\nExecStart=/b", "'/a'", "/a\x00", "/a;qzmark",
	} {
		if p, status := unit(start+value, v); p != "" || status == "read" {
			t.Fatal("ambiguous command accepted")
		}
	}
}

func TestUnitBoundsAndUnknownSyntax(t *testing.T) {
	v, in := setup(t, false)
	for _, tc := range []struct{ data, status string }{
		{"", "unsupported"}, {"[Serv", "unsupported"}, {"[Service-v9]\nExecStart=/x", "unsupported"},
		{"[Unit]\nExecStart=/x", "unsupported"}, {start + "/x\\", "partial"}, {start + "/\xff", "unsupported"},
		{strings.Repeat("x", maxUnit+1), "truncated"}, {strings.Repeat("x", maxLine+1), "truncated"},
		{start + "/" + strings.Repeat("x", maxPath+6), "truncated"},
	} {
		if p, status := unit(tc.data, v); p != "" || status != tc.status {
			t.Fatal("unexpected syntax status", status)
		}
	}
	v.service(admin, "oversize", start+app).meta.Size = maxUnit + 1
	list, out := Find(in)
	if len(list) != 0 || out.Status != "truncated" || out.Skipped != 1 || len(v.opens) != 1 {
		t.Fatal("unit size limit")
	}
}

func TestMissingService(t *testing.T) {
	v, in := setup(t, false)
	if _, out := Find(in); out.Status != "absent" {
		t.Fatal("no systemd directory")
	}
	v.dirs[admin] = nil
	if _, out := Find(in); out.Status != "read" {
		t.Fatal("empty directory")
	}
	v.service(admin, "missing", start+app)
	list, out := Find(in)
	if len(list) != 0 || out.Status != "partial" || out.Skipped != 1 {
		t.Fatal("missing service executable was silently dropped")
	}
	v.deny = admin
	if _, out := Find(in); out.Status != "unreadable" || out.Skipped != 1 {
		t.Fatal("unreadable directory")
	}
}

func TestOverridesAndNoArgumentAccess(t *testing.T) {
	v, in := setup(t, false)
	v.service(admin, "site", start+app)
	v.service(vendor, "site", start+"/qzmark")
	v.service(vendor, "site-b", start+"/qzmark")
	v.service(vendor, "worker@x", start+"/qzmark")
	v.dirs[admin] = append(v.dirs[admin], "site-.service.d", "worker@.service.d", "other.timer", "x.wants")
	v.service(admin, "args", start+"/bin/sh -c /qzmark")
	v.service(admin, "env", start+app+"\nEnvironmentFile=/qzmark")
	v.add(app, "abc")
	list, out := Slot().Find(in)
	if len(list) != 1 || list[0].Path != app || out.Status != "partial" || out.Skipped != 3 {
		t.Fatal("override coverage", out.Status, out.Skipped)
	}
	if len(v.opens) != 4 || strings.Contains(strings.Join(v.opens, ","), "qzmark.service") || v.dataOpens != 0 {
		t.Fatal("read outside service scope")
	}
}

func TestProgramLimit(t *testing.T) {
	v, in := setup(t, false)
	for i := range 2002 {
		name := "x" + strconv.Itoa(i)
		v.service(admin, name, start+"/bin/"+name)
		v.add("/bin/"+name, "abc")
	}
	list, out := Find(in)
	if len(list) != 2000 || out.Status != "truncated" || out.Skipped != 2 || len(v.opens) != 4002 {
		t.Fatal("program count limit", len(list), out.Status, out.Skipped)
	}
}

func TestUnitCountLimit(t *testing.T) {
	v, in := setup(t, false)
	for i := range maxUnits + 1 {
		v.service(admin, strconv.Itoa(i), start+app)
	}
	v.add(app, "abc")
	list, out := Find(in)
	if len(list) != 1 || out.Status != "truncated" || out.Skipped != 1 || len(v.opens) != maxUnits+1 {
		t.Fatal("unit count", out.Status, out.Skipped)
	}
}

func TestDeniedProbesHaveNoDataAccess(t *testing.T) {
	for _, p := range []string{
		"/proc/1/cmdline", "/proc/1/environ", "/opt/.env", "/opt/wp-config.php", "/opt/.npmrc",
		"/opt/.yarnrc.yml", "/opt/auth.json", "/opt/.pypirc", "/opt/pip.conf", "/opt/.netrc",
		"/opt/credentials-test", "/opt/.git-credentials", "/opt/.ssh/key",
	} {
		v, in := setup(t, false)
		v.service(admin, "demo", start+p)
		v.deny = p // Simulate the policy rejecting the probe before opening.
		list, out := Find(in)
		if len(list) != 0 || out.Status != "partial" || out.Skipped != 1 || v.dataOpens != 0 || v.checksums != 0 {
			t.Fatal("denied path made it into the program list")
		}
	}
}

func TestFileBoundsAndClose(t *testing.T) {
	for _, which := range []string{"size", "empty", "mode", "link", "denied", "unit close", "program close", "budget", "shell"} {
		t.Run(which, func(t *testing.T) {
			v, in := setup(t, false)
			v.service(admin, "test", start+app)
			e := v.add(app, "abc")
			status := "partial"
			switch which {
			case "size":
				e.meta.Size, status = 512<<20+1, "truncated"
			case "empty":
				e.meta.Size = 0
			case "mode":
				e.meta.Mode = 0644
			case "link":
				e.meta.Nlink = 2
			case "denied":
				v.deny = app
			case "unit close":
				v.closed = admin + "/test.service"
			case "program close":
				v.closed = app
			case "budget":
				v.stop, status = true, "truncated"
			case "shell":
				e.resolved = "/usr/bin/sh"
			}
			list, out := Find(in)
			if len(list) != 0 || out.Status != status || out.Skipped != 1 || v.dataOpens != 0 {
				t.Fatal("unsafe candidate", out.Status, out.Skipped)
			}
		})
	}
}
