package discover

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/mounts"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	slot "github.com/logic-joe-gmbh/inventory-collector/internal/readers/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Two independent slots, with PID 4 a child of PID 2. No live process,
// registry family or filesystem is consulted.
type errorView struct {
	contract.View
	now   time.Time
	scans int
	table func(int, bool, []byte) ([]byte, error)
}

type errorFile struct {
	*bytes.Reader
	now time.Time
}

func (v *errorView) Active() bool       { return true }
func (v *errorView) Reserve(int64) bool { return true }
func (v *errorView) Release(int64)      {}
func (f errorFile) Resolved() string    { return slot.List }
func (f errorFile) Info() fsaccess.Info {
	return fsaccess.Info{Mode: 0640, UID: 42, Nlink: 1, ModTime: f.now, Size: f.Size()}
}
func (f errorFile) ReadAll(limit int64) ([]byte, error) {
	if f.Size() > limit {
		return nil, contract.ErrTooLarge
	}
	return io.ReadAll(f)
}
func (v *errorView) Stat(p string) (fsaccess.Info, error) {
	if p != slot.Directory {
		panic("unexpected directory")
	}
	return fsaccess.Info{Mode: fs.ModeDir | 0750, UID: 42}, nil
}
func (v *errorView) WithFile(p string, _ contract.Limits, read func(contract.File) error) error {
	if p != slot.List {
		panic("unexpected file")
	}
	instance := func(pid int) string {
		return fmt.Sprintf(`{"id":"%064x","image":"demo/image:1","image_scope":"local","image_id":"sha256:%064x","identity":{"kind":"compose","project":"demo","role":"app%d"},"name_verified":false}`, pid, 7, pid)
	}
	data := fmt.Sprintf(`{"version":2,"generation":"%032x","collected_at":"2026-12-16T08:00:00Z","started_at":"2026-12-16T07:59:59Z","status":"complete","count":2,"instances":[%s,%s]}`, 1, instance(2), instance(3))
	return read(errorFile{bytes.NewReader([]byte(data)), v.now})
}
func (v *errorView) ReadProc(pid int, name string, limit int64) ([]byte, error) {
	parent, init := 1, pid
	if pid == 1 {
		parent = 0
	} else if pid == 4 {
		parent, init = 2, 2
	}
	switch name {
	case "status":
		return fmt.Appendf(nil, "VmSize: 1 kB\nNSpid: %d\n", pid), nil
	case "stat":
		return fmt.Appendf(nil, "%d (demo) S %d%s %d\n", pid, parent, strings.Repeat(" 0", 17), 100+pid), nil
	case "cgroup":
		if pid == 1 {
			return []byte("0::/\n"), nil
		}
		return fmt.Appendf(nil, "0::/docker/%064x\n", init), nil
	case "mountinfo":
		if pid == 1 {
			return []byte("1 0 8:1 / / rw - ext4 block rw\n2 1 7:2 / /srv/a rw - ext4 block rw\n3 1 7:3 / /srv/b rw - ext4 block rw\n"), nil
		}
		data := fmt.Appendf(nil, "3 0 7:%d / / rw - ext4 block rw\n", init)
		if v.table != nil {
			return v.table(pid, limit > fsaccess.MountRootLimit, data)
		}
		return data, nil
	}
	panic("unexpected process file")
}

func packageRow(p readers.Place, name string) readers.Target {
	return readers.Target{Slot: p.Slot, ID: "container:" + string(p.Slot) + "/packages", Kind: "package_database", Status: "read", Components: []contract.Component{{Name: name, Version: "1"}}}
}

func (v *errorView) checkGap(t *testing.T, status, reason string, run func(readers.Place) []readers.Target) {
	t.Helper()
	v.now = time.Date(2026, 12, 16, 8, 1, 0, 0, time.UTC)
	in := contract.Input{Now: v.now, Files: v, Budget: v, Slot: identity.Host, Names: testPolicy()}
	search := containers.New(containers.Options{Enabled: true, Owner: 42, Source: mounts.Source{
		PIDs: func() ([]int, error) {
			v.scans++
			return []int{1, 2, 3, 4}, nil
		},
		Host: func(_ context.Context, fn func(contract.Input) error) error { return fn(in) },
	}})
	result := search.Read(in)
	confirmed := readers.Target{Slot: identity.Host, ID: "containers", Kind: "container_list", Status: result.Status, Reason: result.Reason, Skipped: result.Skipped}
	var neighbour identity.SlotKey
	report := search.Collect(confirmed, func(p readers.Place) []readers.Target {
		if p.PID == 3 {
			neighbour = p.Slot
			return []readers.Target{packageRow(p, "healthy")}
		}
		if p.PID != 2 {
			t.Fatal("wrong process")
		}
		return run(p)
	})
	var inv inventory
	if err := attachContainers(&inv, report); err != nil || report.List.Status != "read" || len(report.Slots) != 2 || neighbour == "" {
		t.Fatal("lost enumeration", err, report.List.Status, report.List.Reasons)
	}
	var reasons []string
	if reason != "" {
		reasons = []string{reason}
	}
	found := false
	for _, target := range inv.Targets {
		if target.Kind != "container_slot" {
			continue
		}
		if target.ID == "container:"+string(neighbour) {
			if target.Status != "read" {
				t.Fatal("lost neighbour")
			}
			continue
		}
		found = true
		if !targetOK(target) || target.Status != status || target.Skipped != 1 || !slices.Equal(target.Reasons, reasons) || report.Retry != (status == "stale") {
			t.Errorf("slot=%s reasons=%v skipped=%d retry=%v", target.Status, target.Reasons, target.Skipped, report.Retry)
		}
	}
	b, err := json.Marshal(inv)
	if !found || len(inv.Components) != 1 || inv.Components[0].Name != "healthy" || err != nil || bytes.Contains(b, []byte("BAIT")) {
		t.Error("failed view leaked or neighbour lost")
	}
}

type errorRegistry struct {
	mode string
	ran  bool
}

func (r *errorRegistry) Hung() bool { return r.mode == "hung" }
func (r *errorRegistry) Bind(readers.Adapters) error {
	if r.mode == "bind" {
		return invalid
	}
	return nil
}
func (r *errorRegistry) Run(_ context.Context, p readers.Place) []readers.Target {
	r.ran = true
	rows := []readers.Target{packageRow(p, "BAIT")}
	extra := readers.Target{Slot: p.Slot, ID: "container:" + string(p.Slot) + "/lockfile:bad", Kind: "lockfile", Status: "read"}
	switch r.mode {
	case "merge":
		return append(rows, extra)
	case "mixed":
		rows = append(rows, extra)
		extra.AccessReason = "mount_skipped"
		rows = append(rows, extra)
		extra.AccessReason = "mount_changed"
	case "mount_skipped", "path_changed", "mount_changed":
		extra.AccessReason = r.mode
	default:
		return rows
	}
	return append(rows, extra)
}

func TestContainerReaderErrorPath(t *testing.T) {
	for _, tc := range []struct {
		mode, status, reason string
		err                  error
	}{
		{"skip", "not_collected", "mount_skipped", fsaccess.ErrMountSkipped},
		{"denied", "unreadable", "", fs.ErrPermission},
		{"io", "unreadable", "", fsaccess.ErrUnreadable},
		{"budget", "truncated", "budget_exhausted", contract.ErrBudget},
		{"local-budget", "truncated", "budget_exhausted", errBudget},
		{"wrong", "unreadable", "wrong_root", fsaccess.ErrWrongRoot},
		{"empty", "unreadable", "empty_root", fsaccess.ErrEmptyRoot},
		{"mount", "stale", "list_changed", fsaccess.ErrMountChanged},
		{"path", "stale", "list_changed", fsaccess.ErrChanged},
		{"merge", "unreadable", "", nil},
		{"bind", "unreadable", "", nil},
		{"hung", "truncated", "budget_exhausted", nil},
		{"mount_skipped", "not_collected", "mount_skipped", nil},
		{"path_changed", "stale", "list_changed", nil},
		{"mount_changed", "stale", "list_changed", nil},
		{"mixed", "stale", "list_changed", nil},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			scan := Scan{Config: &config.Config{Collect: []string{"applications", "containers"}}}
			reg := &errorRegistry{mode: tc.mode}
			calls := 0
			apps := func(readers.Place, *identity.Policy) (list, inventory, []readers.Application, error) {
				calls++
				if tc.err != nil {
					return list{}, inventory{}, nil, fmt.Errorf("/BAIT: %w", tc.err)
				}
				return list{}, inventory{}, nil, nil
			}
			v := &errorView{}
			v.checkGap(t, tc.status, tc.reason, func(p readers.Place) []readers.Target {
				return scan.containerRows(context.Background(), reg, p, testPolicy(), apps)
			})
			want := 1
			if tc.err == fsaccess.ErrChanged {
				want = 2
			}
			if calls != want || reg.ran != (tc.err == nil && tc.mode != "bind" && tc.mode != "hung") {
				t.Fatal("unexpected attempts", calls, reg.ran)
			}
		})
	}
}

func TestContainerTableErrorPath(t *testing.T) {
	for _, tc := range []struct {
		name, status, reason string
		pid                  int
		full, final          bool
		err                  error
	}{
		{"member", "unreadable", "", 4, false, false, contract.ErrUnreadable},
		{"member-denied", "unreadable", "", 4, false, false, fs.ErrPermission},
		{"member-budget", "truncated", "budget_exhausted", 4, false, false, contract.ErrBudget},
		{"init-prefix", "unreadable", "", 2, false, false, contract.ErrDenied},
		{"init-budget", "truncated", "budget_exhausted", 2, false, false, contract.ErrBudget},
		{"init-change", "stale", "list_changed", 2, false, false, fsaccess.ErrMountChanged},
		{"full-io", "unreadable", "", 2, true, false, contract.ErrUnreadable},
		{"full-denied", "unreadable", "", 2, true, false, fs.ErrPermission},
		{"full-budget", "truncated", "budget_exhausted", 2, true, false, contract.ErrBudget},
		{"full-change", "stale", "list_changed", 2, true, false, fsaccess.ErrChanged},
		{"full-gone", "stale", "list_changed", 2, true, false, contract.ErrNotExist},
		{"full-skip", "not_collected", "mount_skipped", 2, true, false, fsaccess.ErrMountSkipped},
		{"malformed", "unreadable", "", 2, true, false, nil},
		{"no-root", "not_collected", "mount_skipped", 2, false, false, nil},
		{"unmapped", "not_collected", "mount_skipped", 2, false, false, nil},
		{"chroot", "unreadable", "wrong_root", 2, false, false, nil},
		{"final-denied", "unreadable", "", 4, false, true, contract.ErrDenied},
		{"final-budget", "truncated", "budget_exhausted", 2, true, true, contract.ErrBudget},
		{"final-gone", "stale", "list_changed", 2, true, true, contract.ErrNotExist},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := &errorView{}
			v.table = func(pid int, full bool, data []byte) ([]byte, error) {
				if tc.final && v.scans != 2 {
					return data, nil
				}
				if tc.name == "unmapped" && (pid == 2 || pid == 4) {
					return []byte("3 0 7:9 / / rw - ext4 block rw\n"), nil
				}
				if pid != tc.pid || full != tc.full {
					return data, nil
				}
				switch tc.name {
				case "malformed":
					return []byte("BAIT truncated"), nil
				case "no-root":
					return nil, nil
				case "chroot":
					return []byte("3 0 7:2 /jail / rw - ext4 block rw\n"), nil
				}
				return nil, fmt.Errorf("/BAIT: %w", tc.err)
			}
			read := false
			v.checkGap(t, tc.status, tc.reason, func(p readers.Place) []readers.Target {
				read = true
				return []readers.Target{packageRow(p, "BAIT")}
			})
			if read != tc.final || v.scans != 2 {
				t.Fatal("unexpected access or rescan", read, v.scans)
			}
		})
	}
}
