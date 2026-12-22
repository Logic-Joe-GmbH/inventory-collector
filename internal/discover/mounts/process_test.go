package mounts

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type scripted struct {
	*view
	read func(int, string) ([]byte, error)
}

func (v scripted) ReadProc(pid int, name string, limit int64) ([]byte, error) {
	if pid != 1 {
		if data, err := v.read(pid, name); data != nil || err != nil {
			return data, err
		}
	}
	return v.view.ReadProc(pid, name, limit)
}

func script(v *view, ids []int, read func(int, string) ([]byte, error)) Source {
	return Source{
		PIDs: func() ([]int, error) { return ids, nil },
		Host: func(_ context.Context, f func(contract.Input) error) error {
			return f(contract.Input{Budget: meter{}, Files: scripted{v, read}})
		},
	}
}

func TestHostEvidence(t *testing.T) {
	const jail = "99 0 8:1 /jail / rw - ext4 device rw\n"
	const snap = "99 0 7:1 / / rw - squashfs device ro\n"
	for _, tc := range []struct {
		name, path, root string
		nested, host     bool
	}{
		{"ordinary", "/user.slice", hostRoot, false, true},
		{"postfix", "/system.slice/system-postfix.slice/postfix@-.service", "", false, true},
		{"sshd", "/system.slice/ssh.service", "", false, true},
		{"mosquitto", "/system.slice/snap.mosquitto.mosquitto.service", "99 0 0:11 / / rw - tmpfs tmpfs rw\n", false, true},
		{"libvirt", "/machine.slice/machine-qemu.scope", hostRoot, false, true},
		{"batch", "/batch.slice/job.service", hostRoot, false, true},
		{"batch jail", "/batch.slice/job.service", jail, false, false},
		{"init", "/init.scope", "", false, true},
		{"outside", "/system.slice-extra/demo.service", "", false, false},
		{"pidhost", "/c5bcprobe/pidhost", child, false, false},
		{"fuseblk", "/user.slice/test", "99 0 0:9 / / rw - fuseblk device rw\n", false, false},
		{"rootless docker", "/user.slice/user@1001.service/docker-" + hexID + ".scope", jail, false, false},
		{"wrong device", "/mail", "1 0 8:2 /spool / rw - ext4 device rw\n", false, false},
		{"snap", "/system.slice/snap.demo.service", snap, false, true},
		{"no snap", "/system.slice/demo.service", snap, false, true},
		{"not squashfs", "/snap.demo.scope", jail, false, false},
		{"RootDirectory", "/system.slice/demo.service", jail, false, true},
		{"delegated", "/system.slice/containerd.service/x.service", jail, false, true},
		{"other slice", "/user.slice/demo.service", jail, false, true},
		{"unknown hostPID", "/standalone", jail, false, false},
		{"overlay", "/system.slice/demo.service", child, false, false},
		{"fuse", "/system.slice/demo.service", "8 0 0:9 /sub / rw - fuse.x device rw\n", false, false},
		{"nested", "/system.slice/demo.service", hostRoot, true, false},
		{"nested snap", "/system.slice/snap.demo.service", snap, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, _ := setup()
			v.host += "8 1 0:9 / /fuse rw - fuse.x device rw\n"
			v.path, v.root = tc.path, tc.root
			s := Scan(script(v, []int{1, 2, 3}, func(pid int, name string) ([]byte, error) {
				if name == "mountinfo" && tc.root == "" {
					return []byte{}, nil
				}
				if name == "status" && tc.nested {
					return fmt.Appendf(nil, "VmSize: 1 kB\nNSpid: %d 1\n", pid), nil
				}
				return nil, nil
			}))
			if tc.name == "rootless docker" {
				if s.Incomplete || len(s.Groups) != 1 || s.Groups[0].Runtime != "docker_rootless" || s.Lookup(2, nil).Slot != "" {
					t.Fatal("lost runtime pattern in user slice")
				}
				return
			}
			if s.Incomplete == tc.host || !tc.host && s.Skipped != 1 ||
				(s.Lookup(2, nil).Slot == identity.Host) != tc.host || s.Lookup(1, nil).Slot != identity.Host {
				t.Fatal("host classification", s.Skipped)
			}
		})
	}
}

func TestDeparturesAndFailures(t *testing.T) {
	v, _ := setup()
	v.path, v.root = "/ordinary", hostRoot
	ids := make([]int, 300)
	for i := range ids {
		ids[i] = i + 1
	}
	s := Scan(script(v, ids, func(pid int, name string) ([]byte, error) {
		if pid%10 == 0 && name == []string{"stat", "status", "cgroup", "mountinfo"}[pid/10%4] {
			return nil, contract.ErrNotExist
		}
		return nil, nil
	}))
	if s.Incomplete || len(s.procs) != 270 || s.Lookup(10, nil).Slot != "" {
		t.Fatal("departures", len(s.procs), s.Skipped)
	}
	for _, file := range []string{"stat", "status", "cgroup", "mountinfo"} {
		s := Scan(script(v, []int{1, 2}, func(_ int, name string) ([]byte, error) {
			if file == name {
				return nil, contract.ErrDenied
			}
			return nil, nil
		}))
		if !s.Incomplete || s.Lookup(2, nil).Slot != "" {
			t.Error("unreadable", file)
		}
	}
}

func TestExitAndKernelThreads(t *testing.T) {
	v, _ := setup()
	for _, state := range []string{"Z", "X", "late zombie", "kernel"} {
		exiting := false
		s := Scan(script(v, []int{1, 3, 2}, func(pid int, name string) ([]byte, error) {
			if pid == 3 {
				switch name {
				case "stat":
					if state == "Z" || state == "X" || exiting {
						if exiting {
							return []byte("3 (dead) Z 2" + strings.Repeat(" 0", 17) + " 10\n"), nil
						}
						return []byte("3 (dead) " + state + " 2" + strings.Repeat(" 0", 17) + " 10\n"), nil
					}
				case "status":
					if state == "kernel" {
						return []byte("NSpid: 3\n"), nil
					}
				case "mountinfo":
					exiting = true
					return nil, contract.ErrUnreadable
				}
			}
			return nil, nil
		}))
		if s.Incomplete || len(s.Groups) != 1 || s.Groups[0].Problem != nil || s.Groups[0].PID != 2 || len(s.Groups[0].members) != 1 {
			t.Fatal(state)
		}
	}
}

func TestInitSelection(t *testing.T) {
	v, _ := setup()
	for _, tc := range []struct {
		name           string
		inner2, inner4 string
		start4, want   int
	}{
		{"exec and sandbox", " 1", " 33", 90, 2},
		{"two leaders", " 1", " 1", 110, 0},
		{"host PID oldest", "", "", 90, 4},
		{"host PID tie", "", "", 100, 0},
	} {
		s := Scan(script(v, []int{1, 4, 3, 2}, func(pid int, name string) ([]byte, error) {
			if name == "status" {
				return fmt.Appendf(nil, "VmSize: 1 kB\nNSpid: %d%s\n", pid, map[int]string{2: tc.inner2, 3: " 9 1", 4: tc.inner4}[pid]), nil
			}
			if name == "stat" && pid == 4 {
				return fmt.Appendf(nil, "4 (exec) S 1%s %d\n", strings.Repeat(" 0", 17), tc.start4), nil
			}
			return nil, nil
		}))
		if s.Incomplete || len(s.Groups) != 1 || s.Groups[0].PID != tc.want ||
			(s.Groups[0].Problem == fsaccess.ErrWrongRoot) != (tc.want == 0) {
			t.Error(tc.name)
		}
	}
}

func TestStatusBounds(t *testing.T) {
	for _, raw := range []string{"", "NSpid: 7", "NSpid: 7 0\n", "NSpid: 8\n", "NSpid: 7\nNSpid: 7\n",
		"NSpid: 7" + strings.Repeat(" 1", 33) + "\n", strings.Repeat("x", 65536) + "\nNSpid: 7\n"} {
		p := process{pid: 7}
		if p.status([]byte(raw)) {
			t.Error("unproved namespace")
		}
	}
}

type rootProbe struct {
	*view
	large, roots []int
}

func (v *rootProbe) ReadMountRoot(pid int) ([]byte, error) {
	v.roots = append(v.roots, pid)
	return v.view.ReadProc(pid, "mountinfo", fsaccess.MountRootLimit)
}

func (v *rootProbe) ReadProc(pid int, name string, limit int64) ([]byte, error) {
	if name == "mountinfo" && limit > fsaccess.MountRootLimit {
		v.large = append(v.large, pid)
	}
	return v.view.ReadProc(pid, name, limit)
}

func TestReadRootBounds(t *testing.T) {
	v, src := setup()
	probe := &rootProbe{view: v}
	src.Host = func(_ context.Context, f func(contract.Input) error) error {
		return f(contract.Input{Budget: meter{}, Files: probe})
	}
	s := Scan(src)
	if s.Incomplete || len(probe.roots) != 3 || len(probe.large) != 2 || probe.large[0] != 1 || probe.large[1] != 2 {
		t.Fatal("unexpected full mount table")
	}
	v, src = setup()
	v.root = child + strings.Repeat("x", fsaccess.MountRootLimit)
	v.path = "/unknown"
	if !Scan(src).Incomplete {
		t.Fatal("unbounded fallback")
	}
}

func TestLookupDepartureNeedsEvidence(t *testing.T) {
	v, _ := setup()
	var cause error
	s := Scan(script(v, []int{1, 2}, func(pid int, name string) ([]byte, error) {
		if name == "stat" {
			return nil, cause
		}
		return nil, nil
	}))
	cause = contract.ErrUnreadable
	if got := s.Lookup(2, nil); got.Departed || got.Slot != "" {
		t.Fatal("permission failure is not an exit")
	}
	cause = contract.ErrNotExist
	if got := s.Lookup(2, nil); !got.Departed || got.Slot != "" {
		t.Fatal("lost proof of exit")
	}
}

func TestContainerInitRoot(t *testing.T) {
	for _, tc := range []struct {
		name, init, member string
		want               error
	}{
		{"postfix", child, "", nil},
		{"sshd", child, "8 0 0:7 /jail / rw - overlay overlay rw\n", nil},
		{"other device", child, "8 0 0:9 / / rw - overlay overlay rw\n", fsaccess.ErrWrongRoot},
		{"no init root", "", child, fsaccess.ErrMountSkipped},
		{"init chroot", "8 0 0:7 /jail / rw - overlay overlay rw\n", child, fsaccess.ErrWrongRoot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, ids := range [][]int{{1, 3, 2}, {1, 2, 3}} {
				v, _ := setup()
				s := Scan(script(v, ids, func(pid int, name string) ([]byte, error) {
					if name != "mountinfo" {
						return nil, nil
					}
					if pid == 2 {
						return []byte(tc.init), nil
					}
					return []byte(tc.member), nil
				}))
				if s.Incomplete || len(s.Groups) != 1 || s.Groups[0].PID != 2 || s.Groups[0].Problem != tc.want {
					t.Fatal("wrong root decision", s.Skipped)
				}
			}
		})
	}
}
