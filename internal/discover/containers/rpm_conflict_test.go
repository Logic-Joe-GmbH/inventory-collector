package containers

import (
	"bytes"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/reader"
)

type rpmCopyView struct {
	contract.View
	files map[string]fsaccess.Info
}

func (v rpmCopyView) Stat(p string) (fsaccess.Info, error) {
	if info, ok := v.files[p]; ok {
		return info, nil
	}
	return fsaccess.Info{}, contract.ErrNotExist
}

func (v rpmCopyView) WithFile(p string, _ contract.Limits, read func(contract.File) error) error {
	info, err := v.Stat(p)
	if err != nil {
		return err
	}
	return read(file{bytes.NewReader(make([]byte, info.Size)), &fixture{info: info, resolved: p}})
}

func rpmCopies(t *testing.T, copies []string) Report {
	t.Helper()
	v, _ := setup(len(copies))
	s := New(v.options())
	n := 0
	report := s.Collect(v.confirm(s), func(p readers.Place) []readers.Target {
		const sql, bdb = "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages"
		files := map[string]fsaccess.Info{"/var/lib/rpm": {Dev: 1, Ino: 1, IsDir: true}}
		info := fsaccess.Info{Dev: 1, Ino: uint64(n + 2), Nlink: 1, Size: 12288}
		switch copies[n] {
		case "conflict":
			files[sql] = info
			files[bdb] = fsaccess.Info{Dev: 1, Ino: 9, Nlink: 1, Size: 4096}
		case "alias":
			files[sql], files[bdb] = info, info
		case "short-sql":
			info.Size = 1
			files[sql] = info
		case "short-bdb":
			info.Size = 1
			files[bdb] = info
		case "absent":
		default:
			t.Fatal("unknown fixture")
		}
		n++
		spec := reader.Slot()
		result := spec.Read(contract.Input{Slot: p.Slot, Budget: v, Files: rpmCopyView{files: files}})
		id := "container:" + string(p.Slot) + "/"
		return []readers.Target{
			{Slot: p.Slot, ID: id + spec.Target, Kind: spec.Kind, Family: spec.Family, Status: result.Status, Reason: result.Reason},
			{Slot: p.Slot, ID: id + "packages:apk", Kind: spec.Kind, Family: "apk", Status: "absent"},
		}
	})
	if n != len(copies) || report.List.Status != "read" || len(report.Slots) != 1 || len(report.Contents) != 1 {
		t.Fatal("lost copies or slot")
	}
	return report
}

func TestRPMConflictOrder(t *testing.T) {
	const conflict = "conflicting_databases"
	for _, tc := range []struct {
		copies         []string
		status, reason string
	}{
		{[]string{"alias", "conflict", "conflict"}, "invalid", conflict},
		{[]string{"conflict", "alias", "conflict"}, "invalid", conflict},
		{[]string{"conflict", "conflict", "alias"}, "invalid", conflict},
		{[]string{"conflict", "alias", "alias"}, "invalid", conflict},
		{[]string{"alias", "conflict", "alias"}, "invalid", conflict},
		{[]string{"alias", "alias", "conflict"}, "invalid", conflict},
		{[]string{"alias", "alias", "alias"}, "invalid", ""},
		{[]string{"short-bdb", "short-sql", "short-bdb"}, "invalid", ""},
		{[]string{"absent", "absent", "absent"}, "absent", ""},
		{[]string{"absent", "conflict", "conflict"}, "partial", ""},
		{[]string{"conflict", "absent", "conflict"}, "partial", ""},
		{[]string{"conflict", "conflict", "absent"}, "partial", ""},
	} {
		t.Run(strings.Join(tc.copies, "-"), func(t *testing.T) {
			report := rpmCopies(t, tc.copies)
			slot := (*report.List.Slots)[0]
			content := report.Contents[slot.Key]
			if slot.Count != len(tc.copies) || len(content.Targets) != 2 || len(content.Variants) != 0 || len(report.Slots[0].Reasons) != 0 {
				t.Fatal("unexpected slot evidence")
			}
			rpm, apk := content.Targets[0], content.Targets[1]
			if rpm.Status != tc.status || rpm.Reason != tc.reason {
				t.Fatalf("got %s %q, want %s %q", rpm.Status, rpm.Reason, tc.status, tc.reason)
			}
			// Incomplete slots already lower absent siblings to partial.
			wantAPK := "partial"
			if tc.status == "absent" {
				wantAPK = "absent"
			}
			if apk.Reason != "" || apk.Status != wantAPK {
				t.Fatal("changed neighbouring database")
			}
		})
	}
}

func TestRPMConflictScope(t *testing.T) {
	key := identity.SlotKey(strings.Repeat("a", 64))
	id := "container:" + string(key) + "/packages:rpm"
	for _, row := range []readers.Target{
		{Slot: identity.Host, ID: "packages:rpm", Kind: "package_database", Status: "invalid"},
		{Slot: key, ID: "container:" + string(key) + "/packages:apk", Kind: "package_database", Status: "invalid"},
		{Slot: key, ID: id, Kind: "lockfile", Status: "invalid"},
		{Slot: key, ID: id, Kind: "package_database", Status: "stale"},
	} {
		var a aggregate
		remaining := 1024
		next := row
		next.Reason = "conflicting_databases"
		if row.Status == "stale" {
			next.Reason = "wal_pending"
		}
		if a.add([]readers.Target{row}, &remaining) != nil || a.add([]readers.Target{next}, &remaining) != nil || a.Targets[0].Reason != "" {
			t.Fatal("changed unrelated reason selection", row.ID, row.Kind, row.Status)
		}
	}
}
