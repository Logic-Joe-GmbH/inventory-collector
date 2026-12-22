package observe

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func TestCombinedEnvelopeLimit(t *testing.T) {
	_, in, _ := setup(t, false)
	slot := identity.SlotKey(strings.Repeat("a", 64))
	key := identity.LocalKey(slot)
	groups := make([]Group, 2000)
	for i := range groups {
		groups[i] = Group{Key: key, Owner: "system:999", Slot: slot, Count: 65536, RSS: maxSafe, CPU: maxSafe, OldestStart: "2027-01-15T07:50:00Z"}
	}
	ports := make([]Port, 4096)
	for i := range ports {
		ports[i] = Port{"tcp", 65535, "loopback", "system:999", slot}
	}
	var cg, cp coverage
	groups = fit(groups, 440<<10, &cg, in.Budget)
	ports = fit(ports, 420<<10, &cp, in.Budget)
	if len(groups)+cg.Skipped != 2000 || len(ports)+cp.Skipped != 4096 || cg.Status != "truncated" || cp.Status != "truncated" {
		t.Fatal("lost limit evidence")
	}
	r := &Resources{}
	for range 512 {
		r.Filesystems = append(r.Filesystems, Filesystem{key, "", "btrfs", maxSafe, maxSafe, maxSafe, maxSafe})
	}
	for range readers.MaxContainers {
		r.Slots = append(r.Slots, Memory{slot, maxSafe})
	}
	data, err := json.Marshal(Values{&Processes{groups, 65536}, r, &ports})
	if err != nil || len(data) > (1<<20)-(16<<10) {
		t.Fatal("too large for envelope", len(data))
	}
}

func TestNoAccessAfterBudget(t *testing.T) {
	s, in, f := setup(t, false)
	in.Budget = exhausted{}
	for _, read := range []contract.Reader{s.Processes, s.Resources, s.Ports} {
		if result := read(in); result.Status != "truncated" || result.Skipped == 0 || len(f.visited) != 0 {
			t.Fatal(result)
		}
	}
}

type exhausted struct{ contract.Meter }

func (exhausted) Reserve(int64) bool { return false }

func TestDisabledAndLateValues(t *testing.T) {
	s, in, _ := setup(t, false)
	s.Ports(in)
	for _, state := range []string{"not_collected", "unreadable", "absent", "invalid", "stale", "unsupported", "too_large", "truncated"} {
		target := readers.Target{Slot: identity.Host, Family: "ports", ID: "ports", Kind: "ports", Status: state}
		if state == "truncated" {
			target.Reason = "budget_exhausted"
		}
		if s.Confirm([]readers.Target{target}).Ports != nil {
			t.Fatal(state)
		}
	}
}

func TestInvalidNumericFields(t *testing.T) {
	if _, ok := realUID([]byte("Uid: 0 0 0 0\nUid: 1 1 1 1\n")); ok {
		t.Fatal("ambiguous owner")
	}
	for _, bad := range []string{"-1", "4294967296", "0x1"} {
		if _, ok := realUID([]byte("Uid: " + bad + " 0 0 0\n")); ok {
			t.Fatal("uid")
		}
	}
	for _, bad := range []string{"01:0001", "ZZ00007F:0050", "0100007F:FFFF0", "0100007F:-001"} {
		if _, _, ok := endpoint(bad, false); ok {
			t.Fatal("bad address")
		}
	}
	s, in, f := setup(t, false)
	f.read = func(pid int, name string) string {
		if name == "stat" {
			return strings.Replace(stat(pid, "nginx", 0), " 100 0 3 ", " 100 0 18446744073709551615 ", 1)
		}
		return sample(pid, name)
	}
	groups, result := s.processes(in, f)
	if len(groups.Groups) != 0 || result.Status != "partial" {
		t.Fatal("rss wrapped")
	}
}
