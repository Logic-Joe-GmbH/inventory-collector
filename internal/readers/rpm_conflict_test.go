package readers

import (
	"context"
	"io/fs"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/reader"
)

type rpmConflictRoot struct{ fakeRoot }

func (rpmConflictRoot) Stat(p string) (fsaccess.Info, error) {
	switch p {
	case "/var/lib/rpm":
		return fsaccess.Info{Dev: 1, Ino: 1, IsDir: true}, nil
	case "/var/lib/rpm/rpmdb.sqlite":
		return fsaccess.Info{Dev: 1, Ino: 2, Nlink: 1, Size: 12288}, nil
	case "/var/lib/rpm/Packages":
		return fsaccess.Info{Dev: 1, Ino: 3, Nlink: 1, Size: 4096}, nil
	default:
		return fsaccess.Info{}, fs.ErrNotExist
	}
}

func rpmConflictRows(t *testing.T) []Target {
	t.Helper()
	r := fixture(t, config.Config{Collect: []string{"containers"}})
	r.slots = []contract.Spec{reader.Slot()}
	r.open = func(Place, *view) (root, error) { return rpmConflictRoot{}, nil }
	var targets []Target
	for _, place := range []Place{host, {Slot: stringsSlot(), PID: 42}} {
		id := "packages:rpm"
		if place.PID != 0 {
			id = "container:" + string(place.Slot) + "/" + id
		}
		rows := r.Run(context.Background(), place)
		if len(rows) != 1 || rows[0].ID != id || rows[0].Slot != place.Slot || rows[0].Kind != "package_database" ||
			rows[0].Status != "invalid" || rows[0].Reason != "conflicting_databases" ||
			len(rows[0].Components) != 0 || len(rows[0].Owners) != 0 {
			t.Fatal("lost or misplaced database conflict", rows)
		}
		targets = append(targets, rows[0])
	}
	return targets
}

func TestRPMConflictRegistry(t *testing.T) {
	rpmConflictRows(t)
}

func TestRPMConflictBoundaries(t *testing.T) {
	result := contract.Result{Status: "invalid", Reason: "conflicting_databases"}
	for _, mutate := range []func(*contract.Spec){
		func(s *contract.Spec) { s.Family = "apk" },
		func(s *contract.Spec) { s.Group = "tools" },
		func(s *contract.Spec) { s.Kind = "lockfile" },
		func(s *contract.Spec) { s.Target = "packages" },
	} {
		s := reader.Slot()
		mutate(&s)
		if validResult(s, result) {
			t.Fatal("foreign target accepted")
		}
	}
	for _, status := range []string{"read", "partial", "stale", "unreadable", "absent", "unsupported"} {
		result.Status = status
		if validResult(reader.Slot(), result) {
			t.Fatal("wrong status accepted", status)
		}
	}
	result.Status = "invalid"
	result.Reason = "unknown_reason"
	if validResult(reader.Slot(), result) {
		t.Fatal("unknown reader reason accepted")
	}
}
