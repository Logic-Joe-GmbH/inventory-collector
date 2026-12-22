package observe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type meter struct{ held int64 }

func (m *meter) Active() bool { return m.held >= 0 && m.held <= 128<<20 }
func (m *meter) Reserve(n int64) bool {
	m.held += n
	return m.Active()
}
func (m *meter) Release(n int64)          { m.held -= n }
func (m *meter) ChecksumRemaining() int64 { return 0 }

type fixture struct {
	contract.View
	t       *testing.T
	meter   *meter
	read    func(int, string) string
	ids     []int
	disks   fsaccess.Disks
	visited []string
}

func (f *fixture) ReadProc(pid int, name string, limit int64) ([]byte, error) {
	switch name {
	case "stat", "status", "cgroup", "mountinfo", "net/tcp", "net/tcp6", "net/udp", "net/udp6":
	default:
		f.t.Fatal("forbidden open", name)
	}
	f.visited = append(f.visited, fmt.Sprintf("%d/%s", pid, name))
	data := f.read(pid, name)
	if int64(len(data)) > limit {
		return nil, contract.ErrTooLarge
	}
	f.meter.Reserve(int64(len(data)))
	return []byte(data), nil
}

func (f *fixture) PIDs() ([]int, error) { return f.ids, nil }

func (f *fixture) System() (fsaccess.System, error) {
	return fsaccess.System{
		SampledUnix: 1800000000, PageSize: 4096, Uptime: 600, Cores: 4, RAM: 16, RAMFree: 8, Swap: 4, SwapFree: 1,
		Loads: [3]uint64{32768, 65536, 0}, Unit: 1024,
	}, nil
}

func (f *fixture) Disks([]byte, func() bool) (fsaccess.Disks, error) { return f.disks, nil }
func (f *fixture) MemoryCurrent(int) (uint64, error)                 { return 11, nil }

func setup(t *testing.T, hidden bool) (*Search, contract.Input, *fixture) {
	t.Helper()
	p, err := identity.New(bytes.Repeat([]byte{9}, 32), identity.Options{NoNames: hidden, Homes: []string{"/custom/BAIT"}})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, meter: &meter{}, ids: []int{1}, read: sample}
	t.Cleanup(func() {
		if f.meter.held != 0 {
			t.Fatal("unbalanced reservations", f.meter.held)
		}
	})
	in := contract.Input{Now: time.Unix(1800000000, 0).UTC(), Names: p, Files: f, Budget: f.meter, Slot: identity.Host}
	return &Search{Lookup: func(int) Location { return Location{Slot: identity.Host, Start: 100, Network: 1} }}, in, f
}

func stat(pid int, comm string, flags int) string {
	f := strings.Fields(strings.Repeat("0 ", 50))
	f[0], f[6], f[11], f[12], f[19], f[21] = "S", strconv.Itoa(flags), "125", "25", "100", "3"
	return fmt.Sprintf("%d (%s) %s\n", pid, comm, strings.Join(f, " "))
}

const header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"

func sample(pid int, name string) string {
	switch name {
	case "stat":
		return stat(pid, "nginx", 0)
	case "status":
		return "Name:\tBAIT\nUid:\t12001 12002 12003 12004\n"
	case "cgroup":
		return "0::/BAIT\n"
	case "mountinfo":
		return "1 0 8:1 / / rw,BAIT - ext4 /dev/BAIT rw\n"
	}
	return header
}

func clean(t *testing.T, value any) string {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, bait := range []string{"BAIT", "12001", "12002", "0100007F", "04030201", "5EED", "123456789", "cmdline", "environ", "slot_key\":\"host"} {
		if strings.Contains(string(b), bait) {
			t.Fatal("leaked", bait)
		}
	}
	return string(b)
}

func TestProcessBait(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		s, in, f := setup(t, hidden)
		f.ids = []int{1, 2, 3, 4, 5}
		f.read = func(pid int, name string) string {
			if name == "stat" {
				switch pid {
				case 3:
					return stat(pid, "nginx) BAIT", 0)
				case 4:
					return stat(pid, "BAIT", 0x200000)
				case 5:
					return stat(pid, "x)\nBAIT", 0)
				}
			}
			return sample(pid, name)
		}
		v, r := s.processes(in, f)
		if r.Status != "read" || len(v.Groups) != 3 || v.KernelThreads != 1 {
			t.Fatal(r)
		}
		g := v.Groups[0]
		if g.Count != 2 || g.RSS != 24576 || g.CPU != 3 || g.Owner != "person" ||
			g.OldestStart != "2027-01-15T07:50:00Z" || (g.Name == "nginx") == hidden ||
			(v.Groups[1].Name != "" || v.Groups[1].Key == "" || v.Groups[2].Name != "") {
			t.Fatal("wrong aggregate or label", g)
		}
		if strings.Contains(clean(t, v), "nginx") == hidden {
			t.Fatal("label policy")
		}
	}
}

func TestUnknownIsNotHost(t *testing.T) {
	s, in, f := setup(t, false)
	s.Lookup = func(int) Location {
		return Location{Slot: identity.SlotKey(strings.Repeat("a", 64)), Start: 100, Network: 3}
	}
	v, r := s.processes(in, f)
	if r.Status != "partial" || r.Reason != "identity_unknown" || r.Skipped != 1 || len(v.Groups) != 0 || len(f.visited) != 1 || f.visited[0] != "1/stat" {
		t.Fatal(r)
	}
	s.Containers = true
	v, r = s.processes(in, f)
	if r.Status != "read" || len(v.Groups) != 1 || v.Groups[0].Slot == "" {
		t.Fatal(r)
	}
	calls := uint64(99)
	s.Lookup = func(int) Location {
		calls++
		return Location{Slot: identity.Host, Start: calls, Network: 3}
	}
	v, r = s.processes(in, f)
	if r.Status != "partial" || len(v.Groups) != 0 {
		t.Fatal("reused PID")
	}
}

func TestProcessLimit(t *testing.T) {
	s, in, f := setup(t, false)
	for i := 2; i <= 2001; i++ {
		f.ids = append(f.ids, i)
	}
	f.read = func(pid int, name string) string {
		if name == "stat" {
			return stat(pid, strconv.Itoa(pid), 0)
		}
		return sample(pid, name)
	}
	v, r := s.processes(in, f)
	if r.Status != "truncated" || r.Skipped != 1 || len(v.Groups) != 2000 {
		t.Fatal(r)
	}
}

func TestDamagedSources(t *testing.T) {
	for _, field := range []string{"stat", "status", "cgroup", "net/tcp", "net/tcp6", "net/udp", "net/udp6", "mountinfo"} {
		for _, bad := range []string{"", "incomplete", "version-99\n", strings.Repeat("x", 8<<20) + "\n"} {
			s, in, f := setup(t, false)
			f.read = func(pid int, name string) string {
				if name == field {
					return bad
				}
				return sample(pid, name)
			}
			var r contract.Result
			switch field {
			case "mountinfo":
				if bad == "version-99\n" {
					continue // mount syntax is tested in fsaccess
				}
				_, r = s.resources(in, f)
			case "stat", "status", "cgroup":
				_, r = s.processes(in, f)
			default:
				r = s.Ports(in)
			}
			if r.Status == "read" || r.Status == "absent" || r.Skipped == 0 {
				t.Fatal(field, len(bad), r)
			}
		}
	}
}

func TestResourceBait(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		s, in, f := setup(t, hidden)
		s.Containers, s.Starts = true, []int{2, 3, 3}
		s.Lookup = func(int) Location {
			return Location{Slot: identity.SlotKey(strings.Repeat("a", 64)), Start: 100, Network: 1}
		}
		for _, point := range []string{"/", "/var/lib/docker", "/var/lib/containers", "/opt/BAIT", "/home/BAIT", "/custom/BAIT", "/volumes/BAIT", "/root/BAIT"} {
			f.disks.Local = append(f.disks.Local, fsaccess.Disk{
				Mount:     fsaccess.Mount{Type: "ext4", Point: point, Root: "/"},
				BlockSize: 4096, Blocks: 100, Free: 63, Available: 60, Files: 120, FreeFiles: 50,
			})
		}
		v, r := s.resources(in, f)
		if r.Status != "read" || len(v.Slots) != 1 || v.Slots[0].Bytes != 22 || v.RAM != 16384 ||
			v.SwapFree != 1024 || v.Cores != 4 || v.Load[0] != 0.5 || len(v.Filesystems) != 8 {
			t.Fatal(r)
		}
		for i, d := range v.Filesystems {
			if (d.Mount != "") != (i == 0 && !hidden) || (d.Key == "") != (d.Mount != "") ||
				d.Size != 409600 || d.Free != 245760 || d.Used != 151552 || d.UsedInodes != 70 {
				t.Fatal("wrong disk")
			}
		}
		clean(t, v)
	}
}

func TestDiskLimitAndOverflow(t *testing.T) {
	s, in, f := setup(t, false)
	for i := range 513 {
		f.disks.Local = append(f.disks.Local, fsaccess.Disk{Mount: fsaccess.Mount{Point: "/mnt/" + strconv.Itoa(i), Type: "xfs"}, BlockSize: 1})
	}
	v, r := s.resources(in, f)
	if len(v.Filesystems) != 512 || r.Status != "truncated" || r.Skipped != 1 {
		t.Fatal(r)
	}
	if _, ok := disk(in.Names, fsaccess.Disk{BlockSize: 4096, Blocks: maxSafe}); ok {
		t.Fatal("overflow")
	}
}

func TestConfirmation(t *testing.T) {
	s, in, f := setup(t, false)
	if clean(t, s.Confirm(nil)) != "{}" || len(f.visited) != 0 {
		t.Fatal("disabled")
	}
	s.out.Processes, s.results[0] = s.processes(in, f)
	s.out.Resources, s.results[1] = s.resources(in, f)
	s.Ports(in)
	var targets []readers.Target
	for _, id := range []string{"processes", "resources", "ports"} {
		targets = append(targets, readers.Target{Slot: identity.Host, Family: id, Kind: id, ID: id, Status: "read"})
	}
	values := s.Confirm(targets)
	if values.Processes == nil || values.Resources == nil || values.Ports == nil || len(*values.Ports) != 0 {
		t.Fatal("missing values")
	}
	golden := `{"processes":{"groups":[{"name":"nginx","owner":"person","count":1,"rss_bytes":12288,"cpu_seconds":1.5,"oldest_start":"2027-01-15T07:50:00Z"}],"kernel_threads":0},"resources":{"ram_bytes":16384,"ram_free_bytes":8192,"swap_bytes":4096,"swap_free_bytes":1024,"load":[0.5,1,0],"cpu_cores":4,"filesystems":[],"slots":[]},"ports":[]}`
	if got := clean(t, values); got != golden {
		t.Fatal(got)
	}
	for i := range targets {
		targets[i].Status, targets[i].AccessReason = "stale", "close_failed"
	}
	if clean(t, s.Confirm(targets)) != "{}" {
		t.Fatal("failed close")
	}
}

func TestDepartedBeforeAndAfterReading(t *testing.T) {
	s, in, f := setup(t, false)
	f.ids = []int{1, 2, 3, 4}
	calls := map[int]int{}
	s.Lookup = func(pid int) Location {
		calls[pid]++
		if pid == 2 || pid == 3 && calls[pid] > 1 {
			return Location{Departed: true}
		}
		if pid == 4 {
			return Location{}
		}
		return Location{Slot: identity.Host, Start: 100}
	}
	f.read = func(pid int, name string) string {
		if pid == 4 {
			return strings.Replace(sample(pid, name), ") S ", ") Z ", 1)
		}
		return sample(pid, name)
	}
	out, r := s.processes(in, f)
	if r.Status != "read" || r.Skipped != 0 || len(out.Groups) != 1 || out.Groups[0].Count != 1 {
		t.Fatal(r)
	}
}

func TestSystemSurvivesDiskFailure(t *testing.T) {
	s, in, f := setup(t, false)
	f.read = func(int, string) string { return "" }
	got, result := s.resources(in, f)
	if got == nil || got.RAM != 16384 || got.RAMFree != 8192 || got.Swap != 4096 ||
		got.SwapFree != 1024 || got.Cores != 4 || got.Load[0] != 0.5 || len(got.Filesystems) != 0 ||
		result.Status != "partial" || result.Skipped != 1 {
		t.Fatal(got, result)
	}
}

func TestStartUsesSystemSampleNotBudgetStart(t *testing.T) {
	s, in, f := setup(t, false)
	in.Now = in.Now.Add(-5 * time.Minute)
	got, r := s.processes(in, f)
	if r.Status != "read" || len(got.Groups) != 1 || got.Groups[0].OldestStart != "2027-01-15T07:50:00Z" {
		t.Fatal(got, r)
	}
}

func TestAliasNeverGetsStandardName(t *testing.T) {
	_, in, _ := setup(t, false)
	d := fsaccess.Disk{Mount: fsaccess.Mount{Type: "ext4", Root: "/private", Point: "/srv"}, BlockSize: 1}
	got, ok := disk(in.Names, d)
	if !ok || got.Mount != "" || got.Key == "" {
		t.Fatal("private bind alias named")
	}
}

func TestStatMayGrow(t *testing.T) {
	line := strings.TrimSpace(stat(1, "nginx", 0))
	want, ok := parseStat([]byte(line), 1)
	got, valid := parseStat([]byte(line+" 123 456\n"), 1)
	if !ok || !valid || got != want {
		t.Fatal("trailing fields changed process")
	}
	if _, valid := parseStat([]byte(strings.TrimSuffix(line, " 0")), 1); valid {
		t.Fatal("short process record")
	}
}
