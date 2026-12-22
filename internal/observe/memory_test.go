package observe

import (
	"fmt"
	"slices"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type memorySource struct {
	*fixture
	readMemory func(int) (uint64, error)
}

func (f memorySource) MemoryCurrent(pid int) (uint64, error) { return f.readMemory(pid) }

func memoryLocation(pid int) Location {
	return Location{Slot: identity.SlotKey(fmt.Sprintf("%064x", pid)), Start: uint64(pid)}
}

func TestMemoryWholeSlotsAtLimit(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		starts, copies, slots int
		skipped               int
	}{
		{"exact", 200, 1, 200, 0},
		{"distinct", 201, 1, 200, 1},
		{"pair-across-limit", 201, 2, 199, 2},
		{"one-large-slot", 201, 201, 0, 201},
		{"all-fit", 200, 200, 1, 0},
		{"several-excess", 205, 1, 200, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, in, f := setup(t, false)
			s.Containers = true
			for pid := tc.starts + 1; pid >= 2; pid-- {
				s.Starts = append(s.Starts, pid)
			}
			s.Starts = append(s.Starts, 2)
			s.Lookup = func(pid int) Location {
				loc := memoryLocation(pid)
				if pid > tc.starts+2-tc.copies {
					loc.Slot = memoryLocation(2).Slot
				}
				return loc
			}
			reads := map[int]bool{}
			v, r := s.resources(in, memorySource{f, func(pid int) (uint64, error) {
				if reads[pid] || len(reads) >= 200 {
					t.Fatal("duplicate or excess read", pid)
				}
				reads[pid] = true
				return 11, nil
			}})
			status := "read"
			if tc.skipped > 0 {
				status = "truncated"
			}
			if r.Status != status || r.Skipped != tc.skipped || r.Reason != "" || v.RAM == 0 ||
				len(v.Slots) != tc.slots || len(reads) != tc.starts-tc.skipped {
				t.Fatal(r, len(v.Slots), len(reads))
			}
			for i, m := range v.Slots {
				pid, copies := i+2, 1
				if tc.copies > 1 && tc.skipped > 0 {
					pid++
				} else if i == 0 {
					copies = tc.copies
				}
				if !reads[pid] || m.Slot != memoryLocation(pid).Slot || m.Bytes != uint64(11*copies) {
					t.Fatal("partial or misattributed slot", pid, m)
				}
			}
		})
	}
}

func TestMemoryCopyFailure(t *testing.T) {
	for _, mode := range []string{"error", "overflow", "reuse", "move", "unknown", "lost", "incomplete"} {
		t.Run(mode, func(t *testing.T) {
			s, in, f := setup(t, false)
			s.Containers, s.Incomplete, s.Starts = true, mode == "incomplete", []int{2, 3, 4, 5}
			var read bool
			s.Lookup = func(pid int) Location {
				loc := memoryLocation(pid)
				if pid != 3 {
					return loc
				}
				loc.Slot = memoryLocation(2).Slot
				switch {
				case mode == "unknown", read && mode == "lost":
					return Location{}
				case read && mode == "reuse":
					loc.Start++
				case read && mode == "move":
					loc.Slot = memoryLocation(4).Slot
				}
				return loc
			}
			v, r := s.resources(in, memorySource{f, func(pid int) (uint64, error) {
				if mode == "unknown" || mode == "incomplete" {
					t.Fatal("unproven membership")
				}
				if pid == 3 {
					read = true
					switch mode {
					case "error":
						return 0, contract.ErrUnreadable
					case "overflow":
						return maxSafe, nil
					}
				}
				return 11, nil
			}})
			want := []Memory{{memoryLocation(4).Slot, 11}, {memoryLocation(5).Slot, 11}}
			reason := "identity_unknown"
			switch mode {
			case "error", "overflow":
				reason = ""
			case "move":
				want = want[1:]
			case "unknown", "lost", "incomplete":
				want = nil
			}
			if v.RAM == 0 || !slices.Equal(v.Slots, want) || r.Status != "partial" ||
				r.Reason != reason || r.Skipped != 4-len(want) {
				t.Fatal(r, v.Slots)
			}
		})
	}
}

func TestMemoryExcessPeer(t *testing.T) {
	for _, mode := range []string{"joins", "unknown-before", "unknown-after"} {
		t.Run(mode, func(t *testing.T) {
			s, in, f := setup(t, false)
			s.Containers = true
			for pid := 2; pid <= 202; pid++ {
				s.Starts = append(s.Starts, pid)
			}
			calls := 0
			s.Lookup = func(pid int) Location {
				loc := memoryLocation(pid)
				if pid == 202 {
					calls++
					if mode == "unknown-before" || mode == "unknown-after" && calls > 1 {
						return Location{}
					}
					if calls > 1 {
						loc.Slot = memoryLocation(2).Slot
					}
				}
				return loc
			}
			v, r := s.resources(in, memorySource{f, func(pid int) (uint64, error) {
				if pid == 202 || mode == "unknown-before" {
					t.Fatal("unproven or excess read", pid)
				}
				return 11, nil
			}})
			want := 0
			if mode == "joins" {
				want = 199
			}
			if v.RAM == 0 || len(v.Slots) != want || r.Skipped != 201-want ||
				r.Status != "truncated" || r.Reason != "identity_unknown" {
				t.Fatal(r, len(v.Slots))
			}
			for _, m := range v.Slots {
				if m.Slot == memoryLocation(2).Slot {
					t.Fatal("lost late copy")
				}
			}
		})
	}
}

func TestMemoryBudgetEndsBeforeFinalProof(t *testing.T) {
	s, in, f := setup(t, false)
	s.Containers, s.Starts = true, []int{2, 3}
	s.Lookup = memoryLocation
	budget := &memoryMeter{meter: f.meter, active: true}
	in.Budget = budget
	v, r := s.resources(in, memorySource{f, func(pid int) (uint64, error) {
		if pid == 3 {
			budget.active = false
		}
		return 11, nil
	}})
	if r.Status != "truncated" || r.Skipped != 2 || len(v.Slots) != 0 || v.RAM == 0 {
		t.Fatal(r, v)
	}
}

type memoryMeter struct {
	*meter
	active bool
}

func (m *memoryMeter) Active() bool { return m.active && m.meter.Active() }
