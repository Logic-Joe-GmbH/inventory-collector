package discover

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
)

func rpmConflictProjection(t *testing.T, host, child readers.Target) Found {
	t.Helper()
	cfg := &config.Config{NoNames: true, Collect: []string{"containers"}}
	stamp := Stamp{Generation: "gen-0123456789abcdef", Collected: time.Unix(1800000000, 0).UTC()}
	l, inv, obs := assemble(nil, &Result{Containers: ContainersNotCollected}, cfg, stamp)
	if retry, err := attachReaders(&l, &inv, []readers.Target{host}, testPolicy(), readers.Place{Slot: identity.Host}); err != nil || retry {
		t.Fatal("host projection failed", err)
	}
	key := identity.SlotKey(strings.Repeat("a", 64))
	id := "container:" + string(key)
	count := 1
	slots := []containers.Slot{{Key: key, Count: count, Images: []identity.ImageKey{identity.ImageKey(strings.Repeat("b", 64))}}}
	report := containers.Report{
		List:     containers.Target{ID: "containers", Kind: "container_list", Status: "read", Generation: strings.Repeat("c", 32), Count: &count, Slots: &slots, Unassigned: &[]containers.Gap{}},
		Slots:    []containers.Target{{ID: id, Kind: "container_slot", Status: "partial", Skipped: 1, Prefix: id + "/"}},
		Contents: map[identity.SlotKey]containers.Contents{key: {Targets: []readers.Target{child}}},
	}
	if attachContainers(&inv, report) != nil || pack(&inv, nil) != nil {
		t.Fatal("container projection failed")
	}
	encode := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	ib, ob := encode(inv), encode(obs)
	l.Inventory, l.Observations = ref(ib), ref(ob)
	f, err := (Store{Now: stamp.Collected}).decode(cfg, stamp.Generation, encode(l), ib, ob)
	if err != nil || len(f.Targets) != 4 || len(f.Document.Components) != 0 {
		t.Fatal("generation rejected or incomplete", err)
	}
	return f
}

func TestRPMConflictProjection(t *testing.T) {
	host := readers.Target{Slot: identity.Host, ID: "packages:rpm", Kind: detect.KindPackageDatabase, Status: "invalid", Reason: "conflicting_databases"}
	child := host
	child.Slot = identity.SlotKey(strings.Repeat("a", 64))
	child.ID = "container:" + string(child.Slot) + "/" + host.ID
	f := rpmConflictProjection(t, host, child)
	want := detect.Target{ID: host.ID, Kind: host.Kind, Status: "invalid", Reasons: []string{host.Reason}, RefPrefix: "pkg:rpm/"}
	if !reflect.DeepEqual(f.Targets[0], want) || len(f.Targets[1].Reasons) != 0 || len(f.Targets[2].Reasons) != 0 {
		t.Fatal("unexpected host, list or slot evidence")
	}
	want.ID, want.RefPrefix = child.ID, child.ID+"/"
	if !reflect.DeepEqual(f.Targets[3], want) {
		t.Fatal("unexpected slot database evidence")
	}
	// A second copy had a different outcome. The aggregate keeps the
	// first reason but changes the status, so do not project that reason.
	child.Status = "partial"
	f = rpmConflictProjection(t, host, child)
	if f.Targets[3].Status != "partial" || len(f.Targets[3].Reasons) != 0 {
		t.Fatal("conflict attributed to mixed copies")
	}
}

func TestRPMConflictScope(t *testing.T) {
	row := detect.Target{ID: "packages:rpm", Kind: detect.KindPackageDatabase, Status: "invalid", Reasons: []string{"conflicting_databases"}, RefPrefix: "pkg:rpm/"}
	for _, mutate := range []func(*detect.Target){
		func(x *detect.Target) { x.Status = "read" },
		func(x *detect.Target) { x.Status = "partial" },
		func(x *detect.Target) { x.Status = "stale" },
		func(x *detect.Target) { x.Kind = "lockfile" },
		func(x *detect.Target) { x.ID, x.RefPrefix = "packages:apk", "pkg:apk/" },
		func(x *detect.Target) { x.RefPrefix = "pkg:deb/" },
		func(x *detect.Target) { x.Reasons = []string{"unknown_reason"} },
		func(x *detect.Target) { x.Reasons = []string{"conflicting_databases", "wal_pending"} },
	} {
		x := row
		mutate(&x)
		if targetOK(x) {
			t.Fatal("unexpected target accepted", x)
		}
	}
	parent := "container:" + strings.Repeat("a", 64)
	for _, id := range []string{"container:x/packages:rpm", parent + "/packages:apk", parent + "/other/packages:rpm"} {
		row.ID, row.RefPrefix = id, id+"/"
		if targetOK(row) {
			t.Fatal("foreign target accepted", id)
		}
	}
	row.ID = parent + "/packages:rpm"
	row.RefPrefix = row.ID + "/"
	if !targetOK(row) || containerBindings(&config.Config{}, map[string]detect.Target{row.ID: row}, nil, nil) {
		t.Fatal("slot membership not required")
	}
	key := identity.SlotKey(strings.Repeat("a", 64))
	child := readers.Target{Slot: identity.Host, ID: row.ID, Kind: row.Kind, Status: row.Status, Reason: row.Reasons[0]}
	report := containers.Report{
		Slots:    []containers.Target{{ID: parent}},
		Contents: map[identity.SlotKey]containers.Contents{key: {Targets: []readers.Target{child}}},
	}
	if attachContainers(&inventory{}, report) == nil {
		t.Fatal("host conflict transferred into a slot")
	}
}
