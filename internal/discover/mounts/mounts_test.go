package mounts

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const hostRoot = "1 0 8:1 / / rw - ext4 BAIT_DEVICE rw\n"
const layer = "4 1 0:7 / /srv/random rw - overlay overlay rw,lowerdir=/srv/BAIT_OPTION,upperdir=/local/u,workdir=/local/w\n"
const child = "90 0 0:7 / / rw - overlay overlay rw\n"
const hexID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type meter struct{}

func (meter) Active() bool       { return true }
func (meter) Reserve(int64) bool { return true }
func (meter) Release(int64)      {}

type view struct {
	contract.View
	start, path, host, root string
	data                    []byte
	closeErr                error
}

func (v *view) ReadProc(pid int, name string, _ int64) ([]byte, error) {
	switch name {
	case "status":
		return []byte("VmSize:\t1 kB\nNSpid:\t" + strconv.Itoa(pid) + "\n"), nil
	case "stat":
		parent := "1"
		if pid == 1 {
			parent = "0"
		}
		if pid == 3 {
			parent = "2"
		}
		return []byte(strconv.Itoa(pid) + " (BAIT) comm) S " + parent + strings.Repeat(" 0", 17) + " " + v.start + "\n"), nil
	case "cgroup":
		if pid == 1 {
			return []byte("0::/\n"), nil
		}
		return []byte("0::" + v.path + "\n"), nil
	case "mountinfo":
		if pid == 1 {
			return []byte(v.host), nil
		}
		if v.root == "" {
			return nil, fsaccess.ErrUnreadable
		}
		return []byte(v.root), nil
	}
	panic("unexpected proc access")
}

func setup() (*view, Source) {
	v := &view{host: hostRoot + layer, start: "100", path: "/docker/" + hexID, root: child}
	return v, Source{
		PIDs: func() ([]int, error) { return []int{1, 3, 2}, nil },
		Host: func(_ context.Context, f func(contract.Input) error) error {
			return f(contract.Input{Budget: meter{}, Files: v})
		},
		Network: func(int) uint64 { return 7 },
	}
}

func TestNetworkChange(t *testing.T) {
	_, src := setup()
	var inode uint64
	src.Network = func(pid int) uint64 {
		if pid != 1 {
			t.Fatal("host comparison did not use PID 1")
		}
		inode++
		return inode
	}
	loc := Scan(src).Lookup(1, nil)
	if loc.Network != 0 || loc.Slot != identity.Host || loc.Start != 100 || inode != 2 {
		t.Fatal("changed namespace")
	}
}

func TestRuntimeGroups(t *testing.T) {
	v, src := setup()
	v.host += "7 1 0:7 / /run/io.containerd.runtime.v2.task/demo/BAIT/rootfs rw - overlay overlay rw\n"
	for path, runtime := range map[string]string{
		"/machine.slice/libpod-" + hexID + ".scope/container":                                  "podman",
		"/user.slice/user@1001.service/machine.slice/libpod-" + hexID + ".scope/container/sub": "podman_rootless",
		"/user.slice/user@1001.service/docker-" + hexID + ".scope":                             "docker_rootless",
		"/system.slice/docker-" + hexID + ".scope":                                             "docker",
		"/kubepods/cri-containerd-short.scope":                                                 "unknown",
		"/kubepods/cri-containerd-" + hexID + ".scope":                                         "cri-containerd",
		"/lxc.payload.demo":                              "lxc",
		"/snap.lxd.daemon.service/lxc.payload.demo":      "lxd",
		"/machine.slice/machine-demo.scope/payload/main": "nspawn",
		"/demo/BAIT":     "containerd_standalone",
		"/machine.slice": "unknown", "/user.slice": "unknown",
	} {
		v.path = path
		s := Scan(src)
		if runtime == "unknown" {
			if !s.Incomplete || s.Lookup(2, nil).Slot != "" {
				t.Fatal("unproved host")
			}
			continue
		}
		if s.Incomplete || len(s.Groups) != 1 || s.Groups[0].Runtime != runtime || len(s.Starts()) != 1 || s.Starts()[0] != 2 {
			t.Errorf("group %s", runtime)
		}
	}
}

func TestLivePlace(t *testing.T) {
	v, src := setup()
	s := Scan(src)
	g := s.Groups[0]
	key := identity.SlotKey(strings.Repeat("b", 64))
	keys := map[*Group]identity.SlotKey{g: key}
	p := g.Place(key, src.Host, nil)
	if g.Problem != nil || p.CheckProcess(context.Background()) != nil || !p.LocalOverlay(g.host.points["/srv/random"]) ||
		s.Lookup(1, nil).Slot != identity.Host || s.Lookup(2, nil).Slot != "" || s.Lookup(3, keys).Slot != key || s.Lookup(3, keys).Network != 7 {
		t.Fatal("proof")
	}
	for range 8 {
		t.Run("parallel", func(t *testing.T) {
			t.Parallel()
			if p.CheckProcess(context.Background()) != nil || !p.Volume("/var/www/html", "/srv/web") {
				t.Error("lost proof")
			}
		})
	}
	data, err := json.Marshal(s)
	if err != nil || bytes.Contains(data, []byte("BAIT")) || bytes.Contains(data, []byte(hexID)) {
		t.Fatal("leak")
	}
	v.start = "101"
	if p.CheckProcess(context.Background()) == nil || s.Lookup(2, keys).Slot != "" || g.Same(Scan(src).Groups[0]) {
		t.Fatal("pid reuse")
	}
	v.start = "100"
	v.path = "/docker/" + strings.Repeat("c", 64)
	if p.CheckProcess(context.Background()) == nil {
		t.Fatal("group changed")
	}
	v.path = "/docker/" + hexID
	v.host = hostRoot
	if p.CheckProcess(context.Background()) != nil || Scan(src).Groups[0].Problem != fsaccess.ErrMountSkipped {
		t.Fatal("late mount")
	}
	v.host = hostRoot + layer
	v.root = strings.Replace(child, " / / ", " /sub / ", 1)
	if p.CheckProcess(context.Background()) == nil || Scan(src).Groups[0].Problem != fsaccess.ErrWrongRoot {
		t.Fatal("chroot")
	}
	v.root = ""
	problem := Scan(src).Groups[0].Problem
	v.root = child
	if problem != fsaccess.ErrUnreadable {
		t.Fatal("SELinux")
	}
}

func TestDataMounts(t *testing.T) {
	if !volume("/var/www/html", "/var/lib/docker/volumes/BAIT/_data") {
		t.Fatal("wordpress volume")
	}
	for _, p := range []string{"/", "/srv/secrets/data", "/run/a", "/var/lib/docker/tmp", "/opt/../etc", "/srv/.ssh/a", "/home/BAIT", "/var/www/config"} {
		if volume("/var/www/html", p) || volume(p, "/srv/app") {
			t.Error("unexpected volume")
		}
	}
	for _, fs := range []string{"nfs", "autofs", "fuse.x", "overlay", "cifs"} {
		host, ok := parseTable([]byte(hostRoot+layer+"3 1 0:8 / /local rw - "+fs+" none rw\n"), true)
		if !ok || host.overlays[host.points["/srv/random"]] {
			t.Error("unproved layer")
		}
	}
	homes, ok := Homes([]byte("BAIT:x:1000:1::/opts/BAIT:/bin/sh\n"))
	if !ok || len(homes) != 1 || homes[0] != "/opts/BAIT" {
		t.Fatal("homes")
	}
}

type file struct{ *bytes.Reader }

func (f file) Info() fsaccess.Info { return fsaccess.Info{Size: f.Size()} }
func (f file) ReadAll(limit int64) ([]byte, error) {
	if f.Size() > limit {
		return nil, contract.ErrTooLarge
	}
	b := make([]byte, f.Size())
	_, err := f.ReadAt(b, 0)
	return b, err
}
func (file) Resolved() string { return "/usr/lib/os-release" }
func (v *view) WithFile(p string, _ contract.Limits, read func(contract.File) error) error {
	if p != "/etc/os-release" && p != "/usr/lib/os-release" {
		panic("unexpected open")
	}
	if v.data == nil {
		return contract.ErrNotExist
	}
	if err := read(file{bytes.NewReader(v.data)}); err != nil {
		return err
	}
	return v.closeErr
}

func TestRootEvidence(t *testing.T) {
	v, _ := setup()
	for _, data := range []string{"", "ID=", "ID=foo\nID=bar\n", "ID='bad", "NAME=BAIT", strings.Repeat("a", 65537)} {
		v.data = []byte(data)
		if ok, _ := prove(v, nil); ok {
			t.Error("empty or invalid root accepted")
		}
	}
	v.data = []byte("ID=\"debian\"\nNAME=BAIT\n")
	if ok, err := prove(v, nil); !ok || err != nil {
		t.Fatal("os")
	}
	v.closeErr = fsaccess.ErrChanged
	if ok, _ := prove(v, nil); ok {
		t.Error("close")
	}
	v.data = nil
	if ok, _ := prove(v, func(contract.View) (bool, error) { return true, nil }); !ok {
		t.Error("packages")
	}
}

func TestFormatLimits(t *testing.T) {
	for _, raw := range []string{"", "1 0 8:1 / / rw", "9::/docker/a\n", strings.Repeat("x", maxTable+1)} {
		b := []byte(raw)
		if _, ok := parseTable(b, true); ok {
			t.Error("table")
		}
		if _, _, ok := stat(1, b); ok || cgroup(b) != "" {
			t.Error("process")
		}
		if _, ok := Homes(b); ok {
			t.Error("homes")
		}
	}
}

func TestNetworkNamespaceBarrier(t *testing.T) {
	v, src := setup()
	v.host += "99 1 0:4 net:[4026532048] /run/docker/netns/demo rw - nsfs nsfs rw\n" +
		"100 1 0:4 mnt:[4026532049] /run/snapd/ns/demo rw - nsfs nsfs rw\n" +
		"101 1 8:1 /gone//deleted /hidden rw - ext4 block rw\n" +
		"102 1 8:1 / /bad\\011point rw - ext4 block rw\n"
	s := Scan(src)
	if s.Incomplete || len(s.Groups) != 1 || s.Groups[0].Problem != nil {
		t.Fatal("network namespace obscured unrelated container")
	}
	v.host += "103 1 8:1 /gone//deleted /srv rw - ext4 block rw\n"
	if Scan(src).Groups[0].Problem == nil {
		t.Fatal("overlay below an inaccessible mount")
	}
}
