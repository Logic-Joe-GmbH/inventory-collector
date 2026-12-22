package containers

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/mounts"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func distinct(n int) (*fixture, list) {
	v, l := setup(n)
	for i := range l.Instances {
		l.Instances[i].Identity.Role = fmt.Sprintf("worker%d", i)
	}
	v.write(l)
	return v, l
}

func TestHealthChecks(t *testing.T) {
	v, _ := distinct(20)
	v.namespace = make(map[int]string)
	v.leader = make(map[int]int)
	checks := func(base int) {
		v.pids = v.pids[:21]
		for i := range 20 {
			pid, init := base+i, 2+i
			v.pids = append(v.pids, pid)
			v.start[pid], v.parent[pid], v.group[pid] = base, 1, v.group[init]
			v.leader[pid] = init
			v.namespace[pid], v.namespace[init] = " 30", " 1"
		}
	}
	checks(100)
	s := New(v.options())
	n := 0
	r := s.Collect(v.confirm(s), func(p readers.Place) []readers.Target {
		n++
		checks(100 + n*25)
		if p.PID > 21 {
			t.Error("selected healthcheck")
		}
		return okCopy(p)
	})
	if r.Retry || r.List.Status != "read" || n != 20 || len(r.Contents) != 20 {
		t.Fatal("healthcheck turnover", n)
	}
}

func TestRestartAndGroupSet(t *testing.T) {
	for _, change := range []string{"restart", "eleventh", "exit", "generation", "same generation", "missing list"} {
		t.Run(change, func(t *testing.T) {
			v, l := distinct(10)
			s := New(v.options())
			var affected identity.SlotKey
			r := s.Collect(v.confirm(s), func(p readers.Place) []readers.Target {
				if p.PID == 11 {
					affected = p.Slot
					switch change {
					case "restart":
						v.start[11]++
					case "eleventh":
						v.pids = append(v.pids, 12)
						v.group[12] = "/docker/" + strings.Repeat("c", 64)
						v.start[12], v.parent[12] = 150, 1
					case "exit":
						v.pids = v.pids[:10]
					case "generation", "same generation":
						if change == "generation" {
							l.Generation = strings.Repeat("d", 32)
						}
						l.Instances[0].Identity.Role = "other"
						v.write(l)
					case "missing list":
						v.errorOpen = contract.ErrNotExist
					}
				}
				return okCopy(p)
			})
			if !r.Retry || affected == "" {
				t.Fatal("missing fresh-namespace retry")
			}
			if change == "generation" {
				if r.List.Status != "partial" || len(r.Slots) != 0 || len(r.Contents) != 0 {
					t.Fatal("mixed list generations")
				}
				return
			}
			if len(r.Slots) != 10 || (r.List.Status == "read") != (change == "restart") {
				t.Fatal("group set", r.List.Status)
			}
			for i, slot := range *r.List.Slots {
				data, ok := r.Contents[slot.Key]
				if slot.Key == affected && (change == "restart" || change == "exit") {
					if ok || r.Slots[i].Status != "stale" || r.Slots[i].Reasons[0] != "list_changed" {
						t.Error("stale contents")
					}
					continue
				}
				if !ok || len(data.Variants) != 1 || (data.Targets[0].Status == "read") != (change == "restart") {
					t.Error("lost neighbour")
				}
			}
		})
	}
}

func TestGapCount(t *testing.T) {
	v, _ := setup(1)
	v.namespace = map[int]string{3: " 1", 4: " 1"}
	extra := func(pid int) {
		v.pids = append(v.pids, pid)
		v.group[pid], v.start[pid], v.parent[pid] = fmt.Sprintf("/unknown%d", pid), 100, 1
	}
	extra(3)
	s := New(v.options())
	if s.snapshot.Skipped != 1 {
		t.Fatal("expected one unknown group before collecting")
	}
	extra(4)
	if mounts.Scan(s.options.Source).Skipped != 2 {
		t.Fatal("expected two unknown groups after collecting")
	}
	r := s.Collect(v.confirm(s), okCopy)
	if !s.Incomplete() || r.Retry || r.List.Status != "partial" || r.List.Reasons[0] != "identity_unknown" || len(r.Contents) != 1 ||
		len(r.Contents[(*r.List.Slots)[0].Key].Variants) != 1 {
		t.Fatal("gap count discarded known contents")
	}
}

type lookupView struct {
	*fixture
	stat, status, cgroup atomic.Int32
}

func (v *lookupView) ReadProc(pid int, name string, limit int64) ([]byte, error) {
	switch name {
	case "stat":
		v.stat.Add(1)
	case "cgroup":
		v.cgroup.Add(1)
	case "status":
		v.status.Add(1)
	default:
		panic("lookup read a mount table")
	}
	return v.fixture.ReadProc(pid, name, limit)
}

func (v *lookupView) Reserve(n int64) bool {
	return n < 100<<10
}

func TestConcurrentLookup(t *testing.T) {
	v, _ := setup(1)
	opts := v.options()
	var active, peak atomic.Int32
	started := make(chan struct{}, 64)
	release := make(chan struct{})
	host := opts.Source.Host
	opts.Source.Host = func(ctx context.Context, read func(contract.Input) error) error {
		if _, ok := v.in.Files.(*lookupView); ok {
			n := active.Add(1)
			defer active.Add(-1)
			for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
			}
			select {
			case <-release:
			default:
				started <- struct{}{}
				<-release
			}
		}
		return host(ctx, read)
	}
	s := New(opts)
	probe := &lookupView{fixture: v}
	v.in.Files, v.in.Budget = probe, probe
	reads := v.reads
	v.errorOpen = contract.ErrDenied
	key := (*s.target.Slots)[0].Key
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			pid, want := 1+i%2, identity.Host
			if pid == 2 {
				want = key
			}
			if loc := s.Lookup(pid); loc.Start != uint64(v.start[pid]) || loc.Slot != want {
				t.Error("known PID lost")
			}
		})
	}
	for range 4 {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			close(release)
			wg.Wait()
			t.Fatal("lookups stalled")
		}
	}
	close(release)
	wg.Wait()
	if peak.Load() != 4 {
		t.Fatal("unexpected concurrency", peak.Load())
	}
	if probe.stat.Load() != 64 || probe.status.Load() != 32 || probe.cgroup.Load() != 64 || v.reads != reads {
		t.Fatal("expensive lookup")
	}
	if s.Lookup(3).Slot != "" || s.Lookup(1).Slot != identity.Host {
		t.Error("new process affected known host")
	}
	v.group[2] = "/docker/" + strings.Repeat("f", 64)
	if s.Lookup(2).Slot != "" {
		t.Error("reassigned group")
	}
}

func TestSharedRoot(t *testing.T) {
	v, _ := distinct(3)
	v.leader = map[int]int{3: 2, 4: 2}
	s := New(v.options())
	r := s.Collect(v.confirm(s), func(readers.Place) []readers.Target {
		t.Fatal("read shared root")
		return nil
	})
	if r.List.Status != "read" || len(r.Slots) != 3 {
		t.Fatal("lost enumeration")
	}
	for _, slot := range r.Slots {
		if slot.Status != "unreadable" || slot.Reasons[0] != "wrong_root" {
			t.Fatal("ambiguous root")
		}
	}
}

func TestUnreadRestart(t *testing.T) {
	v, l := distinct(2)
	l.Instances[0].Identity = placement{Kind: "identity_unknown", Reason: "unproven"}
	v.write(l)
	s := New(v.options())
	r := s.Collect(v.confirm(s), func(p readers.Place) []readers.Target {
		if p.PID != 3 {
			t.Fatal("opened unassigned process")
		}
		v.start[2]++
		return okCopy(p)
	})
	if !r.Retry || r.List.Status != "read" || len(r.Contents) != 1 || r.Slots[0].Status != "read" {
		t.Fatal("missed restart of unread group")
	}
}

func TestExtraRuntimeReason(t *testing.T) {
	for _, runtime := range []string{"libpod", "cri-containerd", "docker"} {
		v, _ := setup(1)
		v.pids = append(v.pids, 3)
		v.start[3], v.parent[3] = 100, 1
		v.group[3] = "/system.slice/" + runtime + "-" + strings.Repeat("d", 64) + ".scope"
		r := v.collect()
		want := "identity_unknown"
		if runtime == "docker" {
			want = "list_changed"
		}
		if r.List.Status != "partial" || r.List.Reasons[0] != want || len(r.Contents) != 1 {
			t.Error(runtime)
		}
	}
}

type admissionView struct {
	*fixture
	scans int
}

func (v *admissionView) ScanPIDs() ([]int, error) {
	v.scans++
	return v.pids, nil
}

func TestFinalScanSeesNewPID(t *testing.T) {
	v, _ := setup(1)
	view := &admissionView{fixture: v}
	v.in.Files = view
	options := v.options()
	options.Source.PIDs = func() ([]int, error) { return []int{1, 2}, nil }
	s := New(options)
	r := s.Collect(v.confirm(s), func(p readers.Place) []readers.Target {
		v.pids = append(v.pids, 3)
		v.group[3] = "/docker/" + strings.Repeat("c", 64)
		v.start[3], v.parent[3] = 150, 1
		return okCopy(p)
	})
	if view.scans != 2 || !r.Retry || r.List.Status != "partial" ||
		len(r.List.Reasons) != 1 || r.List.Reasons[0] != "list_changed" {
		t.Fatal("missed container that joined after first scan")
	}
}
