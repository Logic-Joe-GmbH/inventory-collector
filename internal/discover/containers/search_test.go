package containers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/mounts"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	slot "github.com/logic-joe-gmbh/inventory-collector/internal/readers/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type fixture struct {
	contract.View
	in                  contract.Input
	info, dir           fsaccess.Info
	data                []byte
	pids                []int
	group               map[int]string
	start               map[int]int
	parent              map[int]int
	leader              map[int]int
	namespace           map[int]string
	resolved            string
	closeErr, errorOpen error
	reads               int
}

func (v *fixture) Active() bool        { return true }
func (v *fixture) Reserve(int64) bool  { return true }
func (v *fixture) Release(int64)       {}
func (v *fixture) Resolved() string    { return v.resolved }
func (v *fixture) Info() fsaccess.Info { return v.info }
func (v *fixture) ReadAll(limit int64) ([]byte, error) {
	v.reads++
	if int64(len(v.data)) > limit {
		return nil, contract.ErrTooLarge
	}
	return v.data, nil
}

type file struct {
	*bytes.Reader
	*fixture
}

func (v *fixture) Stat(p string) (fsaccess.Info, error) {
	if p != slot.Directory {
		panic("unexpected stat")
	}
	return v.dir, nil
}
func (v *fixture) WithFile(p string, l contract.Limits, fn func(contract.File) error) error {
	if p != slot.List || l.Read > maxList || l.Memory < maxList {
		panic("unexpected file")
	}
	if v.errorOpen != nil {
		return v.errorOpen
	}
	if err := fn(file{bytes.NewReader(v.data), v}); err != nil {
		return err
	}
	return v.closeErr
}

func (v *fixture) ReadProc(pid int, name string, _ int64) ([]byte, error) {
	switch name {
	case "status":
		return fmt.Appendf(nil, "VmSize: 1 kB\nNSpid: %d%s\n", pid, v.namespace[pid]), nil
	case "stat":
		return []byte(fmt.Sprintf("%d (BAIT_COMM) S %d%s %d\n", pid, v.parent[pid], strings.Repeat(" 0", 17), v.start[pid])), nil
	case "cgroup":
		return []byte("0::" + v.group[pid] + "\n"), nil
	case "mountinfo":
		if pid == 1 {
			var b strings.Builder
			b.WriteString("1 0 8:1 / / rw - ext4 BAIT_DEVICE rw\n")
			for _, p := range v.pids[1:] {
				fmt.Fprintf(&b, "%d 1 7:%d / /srv/BAIT_%d rw - ext4 device rw\n", p, p, p)
			}
			b.WriteString("900 1 7:800 / /run/io.containerd.runtime.v2.task/demo/BAIT/rootfs rw - ext4 device rw\n")
			return []byte(b.String()), nil
		}
		if v.group[pid] == "/demo/BAIT" {
			pid = 800
		} else if init := v.leader[pid]; init != 0 {
			pid = init
		}
		return []byte(fmt.Sprintf("3 0 7:%d / / rw - ext4 device rw\n", pid)), nil
	}
	panic("unexpected process file")
}

func (v *fixture) options() Options {
	return Options{Enabled: true, Owner: 42, Source: mounts.Source{
		PIDs:    func() ([]int, error) { return v.pids, nil },
		Network: func(pid int) uint64 { return uint64(pid) },
		Host:    func(_ context.Context, fn func(contract.Input) error) error { return fn(v.in) },
	}}
}

func (v *fixture) write(l list) {
	b, err := json.Marshal(l)
	if err != nil {
		panic("fixture")
	}
	v.data = b
	v.info.Size = int64(len(b))
}

func setup(n int) (*fixture, list) {
	v := &fixture{pids: []int{1}, group: map[int]string{1: "/"}, parent: map[int]int{1: 0}, start: map[int]int{1: 100}, resolved: slot.List}
	v.in = contract.Input{Now: time.Date(2026, 12, 16, 8, 1, 0, 0, time.UTC), Files: v, Budget: v, Slot: identity.Host}
	v.in.Names, _ = identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{})
	v.info = fsaccess.Info{Mode: 0640, UID: 42, Nlink: 1, ModTime: v.in.Now}
	v.dir = fsaccess.Info{Mode: fs.ModeDir | 0750, UID: 42}
	l := list{2, strings.Repeat("a", 32), "2026-12-16T08:00:00Z", "2026-12-16T07:59:59Z", "complete", "", n, []instance{}}
	for i := range n {
		pid := i + 2
		c := instance{fmt.Sprintf("%064x", pid), "demo/bait_image:1", "local", "sha256:" + strings.Repeat("b", 64), placement{Kind: "compose", Role: "BAIT_ROLE", Project: "bait_project"}, false}
		l.Instances = append(l.Instances, c)
		v.pids = append(v.pids, pid)
		v.group[pid] = "/docker/" + c.ID
		v.parent[pid] = 1
		v.start[pid] = 101
	}
	v.write(l)
	return v, l
}

func (v *fixture) confirm(s *Search) readers.Target {
	r := s.Read(v.in)
	return readers.Target{Slot: identity.Host, ID: "containers", Kind: "container_list", Status: r.Status, Reason: r.Reason, Skipped: r.Skipped}
}
func okCopy(p readers.Place) []readers.Target {
	return []readers.Target{{ID: "container:" + string(p.Slot) + "/packages", Slot: p.Slot, Status: "read", Components: []contract.Component{{Name: "demo", Version: "1"}}}}
}
func (v *fixture) collect() Report {
	s := New(v.options())
	return s.Collect(v.confirm(s), okCopy)
}

func TestGoldenSentinel(t *testing.T) {
	v, l := setup(2)
	v.in.Names, _ = identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{NoNames: true})
	for i := range l.Instances {
		l.Instances[i].Identity = placement{Kind: "identity_unknown", Reason: "unproven"}
	}
	v.write(l)
	r := v.collect()
	key, _ := v.in.Names.ImageKey(l.Instances[0].ImageID)
	b, _ := json.Marshal(r.List)
	want := `{"id":"containers","kind":"container_list","status":"read","generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","count":2,"slots":[],"unassigned":[{"image_key":"` + string(key) + `","count":2,"reason":"identity_unknown"}]}`
	if string(b) != want || len(r.Slots) != 0 {
		t.Fatal("unexpected enumeration")
	}
	other, _ := v.in.Names.ImageKey("sha256:" + strings.Repeat("c", 64))
	if (*r.List.Unassigned)[0].Image == other {
		t.Fatal("unrelated B blocked")
	}
}

func TestBaitProjection(t *testing.T) {
	for _, off := range []bool{false, true} {
		v, l := setup(2)
		v.in.Names, _ = identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{NoNames: off})
		l.Instances[1].Identity = placement{Kind: "service", UUID: "BAIT-uuid", Role: "127.0.0.1", Preview: "1234567890123456789"}
		for i := range l.Instances {
			l.Instances[i].Image = "bait:5555/private:1"
		}
		l.Instances[1].Verified = true
		v.write(l)
		r := v.collect()
		if r.List.Status != "read" || len(r.Slots) != 2 {
			t.Fatal("input")
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal("encoding")
		}
		for _, bait := range []string{"bait", "127.0.0.1", l.Instances[0].ImageID, l.Instances[0].ID, l.Instances[1].ID, "1234567890123456789", "/srv/", "/run/", "/var/lib/"} {
			if strings.Contains(strings.ToLower(string(b)), bait) {
				t.Fatal("private field escaped")
			}
		}
	}
}

func TestCopiesAndLimit(t *testing.T) {
	v, l := setup(201)
	l.Instances[1].ImageID = "sha256:" + strings.Repeat("c", 64)
	v.write(l)
	s := New(v.options())
	n := 0
	r := s.Collect(v.confirm(s), func(p readers.Place) []readers.Target {
		n++
		rows := okCopy(p)
		if n == 2 {
			rows[0].Components[0].Version = "2"
		}
		return rows
	})
	if r.List.Status != "read" || *r.List.Count != 201 || n != 200 || r.Slots[0].Status != "truncated" || r.Slots[0].Skipped != 1 {
		t.Fatal("limit")
	}
	slot := (*r.List.Slots)[0]
	variants := r.Contents[slot.Key].Variants
	if slot.Count != 201 || len(slot.Images) != 2 || len(variants) != 2 || variants[0].Count != 199 || variants[1].Component.Version != "2" {
		t.Fatal("versions")
	}
}

func TestMissingCopy(t *testing.T) {
	v, l := setup(2)
	v.pids = v.pids[:2]
	if r := v.collect(); r.List.Status != "partial" || r.Slots[0].Status == "read" {
		t.Fatal("missing process")
	}
	v, _ = setup(3)
	v.write(l)
	if v.collect().List.Status != "partial" {
		t.Fatal("missing row")
	}
	v, _ = setup(0)
	if r := v.collect(); r.List.Status != "read" || *r.List.Count != 0 {
		t.Fatal("proved empty")
	}
	v.errorOpen = contract.ErrNotExist
	if r := v.collect(); r.List.Status != "not_collected" || !slices.Contains(r.List.Reasons, "no_container_list") {
		t.Fatal("missing list")
	}
}

func TestChangeAndNeighbour(t *testing.T) {
	v, l := setup(2)
	l.Instances[1].Identity.Role = "worker"
	v.write(l)
	s := New(v.options())
	l.Generation = strings.Repeat("e", 32)
	v.write(l)
	r := s.Collect(v.confirm(s), func(p readers.Place) []readers.Target {
		if p.PID == 2 {
			return []readers.Target{{ID: "container:" + string(p.Slot) + "/packages", Slot: p.Slot, Status: "unreadable", AccessReason: "empty_root"}}
		}
		return okCopy(p)
	})
	if r.List.Status != "read" || r.List.Generation == l.Generation || len(r.Slots) != 2 || r.Slots[0].Status == r.Slots[1].Status {
		t.Fatal("stable rollover or neighbour")
	}
	if (*v.collect().List.Slots)[0].Key != (*r.List.Slots)[0].Key {
		t.Fatal("unstable key")
	}
	r = s.Collect(v.confirm(s), func(p readers.Place) []readers.Target { v.start[p.PID]++; return okCopy(p) })
	if !r.Retry || r.List.Status != "read" || len(r.Contents) > 0 || r.Slots[0].Status != "stale" {
		t.Fatal("changed pid")
	}
	l.Instances[0].Identity.Role = "other"
	v.write(l)
	if s.Read(v.in).Status != "partial" {
		t.Fatal("changed list")
	}
}

func TestUnsupportedCounts(t *testing.T) {
	v, _ := setup(0)
	for i, cg := range []string{"/lxc.payload.a", "/lxd/lxc.payload.b", "/machine.slice/machine-a.scope/payload",
		"/user@1001.service/docker-" + strings.Repeat("d", 64) + ".scope", "/user@1001.service/libpod-" + strings.Repeat("e", 64) + ".scope/container", "/demo/BAIT"} {
		p := i*2 + 2
		v.pids = append(v.pids, p, p+1)
		v.group[p], v.group[p+1] = cg, cg
		v.parent[p], v.parent[p+1] = 1, p
		v.start[p], v.start[p+1] = 3, 4
	}
	r := v.collect()
	if r.List.Status != "partial" || len(r.Unsupported) != 6 {
		t.Fatal("missing group")
	}
	for i, name := range []string{"containerd_standalone", "docker_rootless", "lxc", "lxd", "nspawn", "podman_rootless"} {
		u := r.Unsupported[i]
		if u.Runtime != name || u.Status != "unsupported" || *u.Count != 1 {
			t.Error(name)
		}
	}
}

func TestDeselected(t *testing.T) {
	v, _ := setup(1)
	o := v.options()
	o.Enabled = false
	s := New(o)
	if s.Lookup(1).Slot != identity.Host || s.Lookup(2).Slot != "" || len(s.Starts()) != 1 || s.Incomplete() || len(s.NetworkPIDs()) != 0 || v.reads != 0 {
		t.Fatal("host isolation")
	}
}

func TestMetadata(t *testing.T) {
	for _, change := range []func(*fixture){
		func(v *fixture) { v.info.Nlink = 2 }, func(v *fixture) { v.dir.UID++ }, func(v *fixture) { v.info.UID++ },
		func(v *fixture) { v.info.Mode = 0644 }, func(v *fixture) { v.dir.Mode = fs.ModeDir | 0770 }, func(v *fixture) { v.resolved = "/BAIT" },
		func(v *fixture) { v.info.ModTime = v.in.Now.Add(time.Second) }, func(v *fixture) { v.info.Size = maxList + 1 },
		func(v *fixture) { v.info.ModTime = v.in.Now.Add(-11 * time.Minute) },
	} {
		v, _ := setup(1)
		change(v)
		if _, status := load(v.in, 42); status == "read" || v.reads != 0 {
			t.Fatal("metadata not checked before read")
		}
	}
	v, _ := setup(1)
	v.closeErr = fsaccess.ErrUnreadable
	if s, status := load(v.in, 42); status != "unreadable" || s.Count != 0 {
		t.Fatal("close")
	}
}

func TestListFormat(t *testing.T) {
	v, l := setup(1)
	good := string(v.data)
	for _, data := range []string{"", good[:len(good)-1], "a\tb\tc\n", "a\tb\tc\td\n", strings.Repeat("a", maxList+1),
		strings.Replace(good, `"version":2`, `"version":3`, 1), strings.Replace(good, `"count":1`, `"count":1,"count":1`, 1),
		strings.Replace(good, "{", `{"BAIT":true,`, 1), strings.Replace(good, "name_verified", "Name_verified", 1),
		strings.Replace(good, "2026-12-16", "2027-12-16", 1), strings.Replace(good, "08:00", "07:00", 1),
		strings.Replace(good, "bait_image", "evil@host", 1), strings.Replace(good, `"role":`, `"role":"old","role":`, 1),
		strings.Replace(good, `"instances":[`, `"instances":[[[[[`, 1)} {
		if _, status := parse([]byte(data), v.in.Now); status == "read" {
			t.Error("malformed list")
		}
	}
	l.Count = 2
	l.Instances = append(l.Instances, l.Instances[0])
	v.write(l)
	if _, status := parse(v.data, v.in.Now); status != "invalid" {
		t.Fatal("duplicate id")
	}
	v, l = setup(0)
	for _, code := range []string{"incomplete", "image_failed", "first_failed", "unconfirmed"} {
		l.Status, l.Error, l.StartedAt = "partial", code, ""
		v.write(l)
		r := v.collect()
		if r.List.Status != "partial" || !slices.Contains(r.List.Reasons, code) || r.List.Count != nil {
			t.Fatal("silent helper failure")
		}
	}
}

func TestCoolify(t *testing.T) {
	v, l := setup(3)
	for i := range l.Instances {
		// The list helper normalizes a missing database preview before writing v2.
		l.Instances[i].Identity = placement{Kind: "database", Role: "database", UUID: "DB", Preview: strconv.Itoa(i / 2)}
		l.Instances[i].Verified = true
	}
	v.write(l)
	r := v.collect()
	if r.List.Status != "read" || len(r.Slots) != 2 {
		t.Fatal("preview not separate")
	}
	for _, p := range []placement{
		{Kind: "service", UUID: "A", Role: "web"}, {Kind: "application", UUID: "A", Role: "web"},
		{Kind: "database", UUID: "DB", Role: "database"}, {Kind: "legacy", UUID: "3", Role: "web", Preview: "0"},
		{Kind: "identity_unknown", Reason: "unproven", Preview: "0"},
	} {
		l.Instances[0].Identity = p
		v.write(l)
		if v.collect().List.Status != "invalid" {
			t.Fatal("unproved identity")
		}
	}
}

func TestHungReaderStopsRemainingCopies(t *testing.T) {
	v, _ := setup(3)
	opts := v.options()
	n := 0
	opts.Hung = func() bool { return n > 0 }
	s := New(opts)
	r := s.Collect(v.confirm(s), func(p readers.Place) []readers.Target { n++; return okCopy(p) })
	if n != 1 || r.List.Status != "truncated" || r.List.Skipped == 0 || len(r.Contents) > 0 || r.Retry {
		t.Fatal("continued after hung reader", n, r.List)
	}
}

func TestMissingReleaseCountsEmptyRoot(t *testing.T) {
	v, _ := setup(1)
	opts := v.options()
	opts.Passwd = func(readers.Place) ([]byte, error) { return nil, fsaccess.ErrEmptyRoot }
	s := New(opts)
	r := s.Collect(v.confirm(s), func(readers.Place) []readers.Target { t.Fatal("read without valid os-release"); return nil })
	if len(r.Slots) != 1 || r.Slots[0].Status != "unreadable" || r.Slots[0].Skipped != 1 || !slices.Equal(r.Slots[0].Reasons, []string{"empty_root"}) {
		t.Fatal(r.Slots)
	}
}

func TestListStartEvidence(t *testing.T) {
	v, l := setup(1)
	good := string(v.data)
	field := `"started_at":"` + l.StartedAt + `",`
	for _, replacement := range []string{"", field + field, `"started_at":null,`, `"started_at":"2026-12-16T07:59:59+00:00",`, `"started_at":"2026-12-16T08:00:01Z",`} {
		v.data = []byte(strings.Replace(good, field, replacement, 1))
		v.info.Size = int64(len(v.data))
		if r := v.collect(); r.List.Status != "invalid" || r.List.Count != nil || r.List.StartedAt != "" {
			t.Fatal("unproven list accepted")
		}
	}
	fresh := l
	fresh.StartedAt = v.in.Now.Add(-10 * time.Minute).Format(time.RFC3339Nano)
	if l.same(fresh) {
		t.Fatal("same generation changed its beginning")
	}
	fresh.Generation = strings.Repeat("b", 32)
	v.write(fresh)
	r := v.collect()
	out, err := json.Marshal(r.List)
	if err != nil || r.List.Status != "read" || r.List.StartedAt != fresh.StartedAt || bytes.Contains(out, []byte("started_at")) {
		t.Fatal("fresh local proof at inclusive boundary")
	}
	fresh.StartedAt = v.in.Now.Add(-10*time.Minute - time.Nanosecond).Format(time.RFC3339Nano)
	v.write(fresh)
	if r := v.collect(); r.List.Status != "stale" || r.List.Count != nil {
		t.Fatal("completion hid stale enumeration")
	}
}
