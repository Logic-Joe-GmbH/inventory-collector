package readers

import (
	"slices"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

func TestInventoryPriority(t *testing.T) {
	parts := []Part{
		{0, 1, 1, Required}, {1, 1, 1, Enumeration}, {2, 1, 1, ContainerContent},
		{3, 1, 3, ContainerContent}, {4, 1, 1, ContainerContent}, {5, 1, 1, ArchiveOrProgram},
		{6, 1, 5, Transitive},
	}
	for room, want := range map[int][]bool{
		7: {true, true, true, true, true, true, true},
		6: {true, true, true, true, true, true, false},
		5: {true, true, true, true, true, false, false},
		4: {true, true, true, false, false, false, false},
		2: {true, true, false, false, false, false, false},
		1: {true, false, false, false, false, false, false},
	} {
		targets := []Target{{Slot: identity.Host}, {Kind: "container_list"}, {Slot: "b"}, {Slot: "a"}, {Slot: "a"}, {}, {}}
		for i := range targets {
			targets[i].Status = "read"
		}
		keep, err := Fit(16<<20-room, targets, parts)
		if err != nil || !slices.Equal(keep, want) {
			t.Fatalf("room %d: %v %v", room, keep, err)
		}
		for i, t1 := range targets {
			if keep[i] && t1.Status != "read" || !keep[i] && (t1.Status != "truncated" || t1.Skipped != parts[i].Count) {
				t.Fatalf("incorrect target %d: %+v", i, t1)
			}
		}
	}
	if _, err := Fit(16<<20+1, nil, nil); err == nil {
		t.Fatal("oversized mandatory inventory accepted")
	}
	if _, err := Fit(16<<20, []Target{{Slot: identity.Host}}, parts[:1]); err == nil {
		t.Fatal("mandatory host component silently dropped")
	}
}
