package reader

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/bdb"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/header"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/sqlite"
)

const (
	traditional = "/var/lib/rpm/"
	system      = "/usr/lib/sysimage/rpm/"
)

func TestLocations(t *testing.T) {
	slot := Slot()
	if slot.Target != "packages:rpm" || slot.Kind != "package_database" || slot.Read == nil || slot.Owned == nil {
		t.Fatal("incomplete slot")
	}
	if result := slot.Read(newView().input()); result.Status != "absent" || result.Reason != "" {
		t.Fatal(result.Status)
	}
	for _, base := range []string{traditional, system} {
		for _, kind := range []string{db, sql} {
			v := newView()
			v.put(base+kind, synthetic(kind), 4)
			if result := slot.Read(v.input()); result.Status != "read" || len(result.Components) != 0 {
				t.Fatal("empty table", result.Status)
			}
			v.put(base+kind, synthetic(kind, rpm("demo", false)), 4)
			v.put(base+"__db.001", []byte("BAIT"), 9)
			result := slot.Read(v.input())
			if result.Status != "read" || len(result.Components) != 1 || len(result.Owners) != 1 ||
				result.Owners[0].Inode != 4 || slices.Contains(v.stats, base+"__db.001") {
				t.Fatal("database not read", result.Status)
			}
		}
		v := newView()
		v.put(base+ndb, []byte("BAIT"), 1)
		if result := slot.Read(v.input()); result.Status != "unsupported" || result.Reason != "" || len(v.opened) != 0 {
			t.Fatal("ndb", result.Status)
		}
	}
}

func TestFedoraDirectoryLink(t *testing.T) {
	v := newView()
	for _, base := range []string{traditional, system} {
		dir := strings.TrimSuffix(base, "/")
		v.put(dir, nil, 1)
		info := v.metadata[dir]
		info.IsDir = true
		v.metadata[dir] = info
	}
	v.put(system+sql, synthetic(sql, rpm("demo", false)), 3)
	v.denied = traditional + db
	if result := read(v.input()); result.Status != "read" || result.Reason != "" || len(result.Components) != 1 ||
		slices.Contains(v.stats, traditional+db) || !slices.Contains(v.stats, system+db) {
		t.Fatal("unnecessary probe behind directory alias", result.Status)
	}
}

func TestAliasesAndConflicts(t *testing.T) {
	v := newView()
	data := synthetic(sql, rpm("demo", false))
	v.put(traditional+sql, data, 3)
	v.put(system+sql, data, 3)
	if result := read(v.input()); result.Status != "read" || result.Reason != "" || len(result.Components) != 1 ||
		slices.Contains(v.opened, system+sql) || !slices.Contains(v.stats, system+sql) {
		t.Fatal("same inode read twice or alias not checked", result.Status)
	}
	for _, pair := range []struct {
		first, second string
		otherDevice   bool
	}{
		{traditional + sql, system + sql, false},
		{traditional + sql, system + sql, true},
		{traditional + sql, system + db, false},
		{traditional + sql, system + ndb, false},
		{traditional + sql, traditional + db, false},
		{system + sql, system + db, false},
	} {
		w := newView()
		w.put(pair.first, data, 3)
		w.put(pair.second, data, 4)
		if pair.otherDevice {
			info := w.metadata[pair.first]
			info.Dev++
			w.metadata[pair.second] = info
		}
		result := read(w.input())
		if result.Status != "invalid" || result.Reason != "conflicting_databases" || len(result.Components) != 0 ||
			len(result.Owners) != 0 || len(w.opened) != 0 {
			t.Fatal("ambiguous databases", pair, result.Status, result.Reason)
		}
	}
	v.denied = system + db
	if result := read(v.input()); result.Status != "unreadable" || result.Reason != "" {
		t.Fatal("incomplete alternative", result.Status)
	}
	v.denied = ""
	v.put(system+db, data, 3)
	if result := read(v.input()); result.Status != "invalid" || result.Reason != "" {
		t.Fatal("ambiguous format of one file", result.Status)
	}
	v.put(system+db, data, 0)
	if result := read(v.input()); result.Status != "unreadable" || result.Reason != "" {
		t.Fatal("missing inode", result.Status)
	}
}

func TestSnapshot(t *testing.T) {
	for _, suffix := range []string{"-wal", "-journal"} {
		for _, late := range []bool{false, true} {
			v := newView()
			data := synthetic(sql, rpm("demo", false))
			v.put(system+sql, data, 8)
			v.put(traditional+sql, data, 8)
			p := system + sql + suffix
			v.put(p, nil, 9)
			v.put(system+sql+"-shm", make([]byte, 32768), 10)
			if got := read(v.input()); got.Status != "read" || len(got.Components) != 1 {
				t.Fatal("empty sidecar", got.Status)
			}
			change := func() { v.put(p, []byte{1}, 9) }
			if late {
				v.onRead = change
			} else {
				change()
			}
			got := read(v.input())
			if got.Status != "stale" || got.Reason != "wal_pending" || len(got.Components) != 0 ||
				len(got.Owners) != 0 || !slices.Contains(v.stats, p) || slices.Contains(v.opened, p) ||
				slices.Contains(v.stats, system+sql+"-shm") {
				t.Fatal("sidecar not checked safely", got.Status)
			}
		}
	}
	v := newView()
	data := synthetic(sql, rpm("demo", false))
	v.put(traditional+sql, data, 1)
	v.denied = traditional + sql + "-wal"
	if result := read(v.input()); result.Status != "unreadable" {
		t.Fatal("unverified probe", result.Status)
	}
	v.denied = ""
	data[95]++
	if result := read(v.input()); result.Status != "read" || result.Reason != "" || len(result.Components) != 1 {
		t.Fatal("counter mismatch", result.Status)
	}
}

func TestChangedAndClose(t *testing.T) {
	for _, kind := range []string{db, sql} {
		p := system + kind
		for i := range 5 {
			v := newView()
			v.put(p, synthetic(kind, rpm("demo", false)), 5)
			v.onRead = func() {
				info := v.metadata[p]
				switch i {
				case 0:
					info.Dev++
				case 1:
					info.Ino++
				case 2:
					info.Size++
				case 3:
					info.ModTime = time.Unix(1, 0)
				case 4:
					v.put(traditional+db, nil, 6)
				}
				v.metadata[p] = info
			}
			got := read(v.input())
			if got.Status != "stale" || got.Reason == "conflicting_databases" || len(got.Components) != 0 || len(got.Owners) != 0 {
				t.Fatalf("change %d: %s", i, got.Status)
			}
		}
		v := newView()
		v.put(p, synthetic(kind, rpm("demo", false)), 5)
		v.closeFail = p
		got := read(v.input())
		if got.Status != "unreadable" || len(got.Components) != 0 || len(got.Owners) != 0 {
			t.Fatal("close", got.Status)
		}
		if matches, err := owned(v.input(), []string{"/bin/demo"}); len(matches) != 0 || err == nil {
			t.Fatal("close accepted for ownership")
		}
	}
}

func TestHeaderGapsAndKeys(t *testing.T) {
	for _, kind := range []string{sql, db} {
		v := newView()
		v.put(system+kind, synthetic(kind, nil, rpm("", true), []byte{1}, rpm("ok", false)), 4)
		got := read(v.input())
		if got.Status != "truncated" || got.Skipped != 2 || len(got.Components) != 1 || got.Components[0].Name != "ok" {
			t.Fatalf("header gap: %s %d", got.Status, got.Skipped)
		}
		if _, err := owned(v.input(), []string{"/bin/demo"}); err == nil {
			t.Fatal("incomplete scan must fail ownership")
		}
		v.put(system+kind, synthetic(kind, rpm("ok", false), rpm("ok", false)), 4)
		if result := read(v.input()); result.Status != "truncated" || result.Skipped != 1 {
			t.Fatal("duplicate coordinate", result.Status)
		}
	}
}

func TestOwnershipSpellings(t *testing.T) {
	for _, kind := range []string{sql, db} {
		v := newView()
		v.put(traditional+kind, synthetic(kind, rpm("demo", false), rpm("", true)), 9)
		// The registry includes /bin only when its alias is proven.
		got, err := Slot().Owned(v.input(), []string{"/usr/bin/demo", "/bin/demo", "/usr/bin/other"})
		if err != nil || len(got) != 1 || got[0] != "/bin/demo" {
			t.Fatal("wrong ownership answer", err)
		}
		v.stopped = true
		if _, err := owned(v.input(), []string{"/bin/demo"}); err == nil {
			t.Fatal("inactive budget is not a negative answer")
		}
	}
}

func TestBudget(t *testing.T) {
	for _, kind := range []string{db, sql} {
		v := newView()
		blob := rpm("demo", false)
		v.put(system+kind, synthetic(kind, blob), 6)
		s := scan{in: v.input()}
		v.onRead = func() {
			if v.reserved < 33<<20 || v.reserved > 128<<20 {
				t.Fatal("missing memory lease")
			}
		}
		if got := s.run(); got.Status != "read" || v.bytes == 0 || v.limits.Read < 512<<20 ||
			s.left.Bytes != (512<<20)-int64(len(blob)) || s.left.Records != header.MaxRecords-1 {
			t.Fatal("budget", got.Status)
		}
		v.onRead = func() { v.stopped = true }
		if got := read(v.input()); got.Status != "truncated" || got.Skipped == 0 {
			t.Fatal("inactive lease", got.Status)
		}
	}
	for _, tc := range []struct {
		left header.Limits
		want error
	}{
		{header.Limits{Records: 1}, header.ErrBytes},
		{header.Limits{}, header.ErrRecords},
		{header.Limits{Bytes: 512 << 20, Records: 1}, header.ErrSteps},
	} {
		s := scan{in: newView().input(), left: tc.left}
		if s.row(rpm("test", false)) || s.cause != tc.want {
			t.Fatal("lost abort reason", s.cause)
		}
	}
}

func TestFailureClasses(t *testing.T) {
	for status, group := range map[string][]error{
		"stale":       {sqlite.ErrWAL, sqlite.ErrChanged, sqlite.ErrJournal, bdb.ErrChanged},
		"unsupported": {bdb.ErrUnsupported, sqlite.ErrUnsupported},
		"too_large":   {bdb.ErrFileSize, sqlite.ErrFileSize},
		"unreadable":  {bdb.ErrRead, sqlite.ErrState, sqlite.ErrRead, contract.ErrDenied},
		"invalid":     {sqlite.ErrShort, sqlite.ErrInvalid, sqlite.ErrNoPackages, bdb.ErrInvalid, bdb.ErrShort},
		"truncated": {sqlite.ErrBytes, sqlite.ErrRecordSize, sqlite.ErrSchema, sqlite.ErrDepth,
			sqlite.ErrSteps, sqlite.ErrInactive, sqlite.ErrRecords, sqlite.ErrStopped,
			bdb.ErrRecordSize, bdb.ErrBudget, bdb.ErrRecords, bdb.ErrStopped, contract.ErrBudget},
	} {
		for _, err := range group {
			if got := failure(err); got.Status != status || status == "truncated" && got.Skipped < 1 {
				t.Fatal("unmapped failure", err)
			}
		}
	}
}

func policy(t *testing.T, noNames bool) *identity.Policy {
	t.Helper()
	p, err := identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{NoNames: noNames})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBaitRPM(t *testing.T) {
	for _, kind := range []string{db, sql} {
		for _, noNames := range []bool{false, true} {
			v := newView()
			v.put(traditional+kind, synthetic(kind, rpm("test++", false)), 9)
			v.put("/etc/os-release", []byte("ID=rhel\nVERSION_ID=\"9.9\"\nNAME=BAIT_NAME\n"), 21)
			in := v.input()
			in.Names = policy(t, noNames)
			got := read(in)
			body, err := json.Marshal(got)
			if err != nil || got.Status != "read" || len(got.Components) != 1 ||
				bytes.Contains(body, []byte("BAIT")) || bytes.Contains(body, []byte("/var/")) ||
				bytes.Contains(body, []byte("/bin/")) || bytes.Contains(body, []byte("/home/")) {
				t.Fatal("foreign field escaped or incomplete output", got.Status)
			}
			const want = "pkg:rpm/rhel/test%2B%2B@3:1.0%5Ex-2.el9?arch=x86_64&distro=rhel-9.9&upstream=sample-1-2.src.rpm"
			c := got.Components[0]
			if c.Purl != want || c.BOMRef != want || len(c.Properties) != 1 || c.Properties[0].Value != "unknown" {
				t.Fatal("unexpected package representation")
			}
		}
	}
}

func TestRPMReleaseClaims(t *testing.T) {
	const foundation = "Rocky Enterprise Software Foundation"
	for _, row := range []struct{ id, version, vendor, key string }{
		{"almalinux", "8", "AlmaLinux", "2ae81e8aced7258b"},
		{"almalinux", "8.10", "AlmaLinux", "51d6647ec21ad6ea"},
		{"almalinux", "9.4", "AlmaLinux", "d36cb86cb86b3716"},
		{"almalinux", "10.1", "AlmaLinux", "dee5c11cc2a1e572"},
		{"rocky", "8.9", "Rocky", "15af5dac6d745a60"},
		{"rocky", "9", foundation, "702d426d350d275d"},
		{"rocky", "10.0.1", foundation, "5b106c736fedfc85"},
	} {
		t.Run(row.id+"/"+row.version, func(t *testing.T) {
			p := header.Package{Name: "sample", EVR: "1-2", Arch: "noarch", SourceRPM: "sample-1-2.src.rpm", Vendor: row.vendor, ClaimedKeyID: row.key}
			check := func(pkg header.Package, id, version string, want bool) {
				t.Helper()
				v := newView()
				v.put("/etc/os-release", []byte("ID="+id+"\nVERSION_ID=\""+version+"\"\n"), 1)
				c := component(pkg, release(v))
				props := map[string]string{}
				for _, field := range c.Properties {
					props[field.Name] = field.Value
				}
				if want {
					if props["secmon:package-origin"] != "distro" || props["secmon:origin-evidence"] != "package_candidate" ||
						props["secmon:rpm-vendor"] != row.vendor || props["secmon:rpm-key-id"] != row.key ||
						!strings.Contains(c.Purl, "&distro="+id+"-"+version+"&") {
						t.Fatal("missing or excessive release evidence")
					}
				} else if _, ok := props["secmon:origin-evidence"]; ok || props["secmon:package-origin"] != "unknown" {
					t.Fatal("unproven release claim")
				}
			}
			check(p, row.id, row.version, true)
			if row.id == "rocky" {
				swapped := p
				swapped.Vendor = "Rocky"
				if row.vendor == "Rocky" {
					swapped.Vendor = foundation
				}
				check(swapped, row.id, row.version, false)
			}
			major, _, _ := strings.Cut(row.version, ".")
			for _, version := range []string{"7", "8", "9", "10", "11", "0" + major, major + "0", major + ".x", major + ".1.2.3", ""} {
				if version != major {
					check(p, row.id, version, false)
				}
			}
			for _, id := range []string{"almalinux", "rocky", "rhel", "fedora", ""} {
				if id != row.id {
					check(p, id, row.version, false)
				}
			}
			for _, change := range []func(*header.Package){
				func(q *header.Package) { q.Vendor = "" },
				func(q *header.Package) { q.Vendor = "Red Hat, Inc." },
				func(q *header.Package) { q.ClaimedKeyID = "" },
				func(q *header.Package) { q.ClaimedKeyID = strings.ToUpper(row.key) },
				func(q *header.Package) { q.ClaimedKeyID = "0123456789abcdef" },
				func(q *header.Package) { q.Name = "epel-sample" },
				func(q *header.Package) { q.EVR = "1-2.EPEL" },
				func(q *header.Package) { q.SourceRPM = "sample-1-2.ePeL.src.rpm" },
			} {
				q := p
				change(&q)
				check(q, row.id, row.version, false)
			}
		})
	}
}

func TestDistribution(t *testing.T) {
	for _, text := range []string{"", "ID=rhel\n", "ID=rhel\nID=fedora\nVERSION_ID=9",
		"ID=rhel\nVERSION_ID=8\nVERSION_ID=9", "ID=BAIT\nVERSION_ID=9", "ID=rhel\nVERSION_ID=10.2.3.4"} {
		v := newView()
		v.put(system+db, synthetic(db, rpm("demo", false)), 5)
		v.put("/etc/os-release", []byte(text), 7)
		v.put("/usr/lib/os-release", []byte("ID=fedora\nVERSION_ID=45"), 8)
		got := read(v.input())
		if got.Status != "read" || len(got.Components) != 1 || !strings.HasPrefix(got.Components[0].Purl, "pkg:rpm/demo@") ||
			strings.Contains(got.Components[0].Purl, "distro") {
			t.Fatal("invalid primary OS data replaced by guess")
		}
	}
	v := newView()
	v.put("/usr/lib/os-release", []byte("ID='fedora'\nVERSION_ID=45"), 8)
	if d := release(v); d.id != "fedora" || d.version != "45" {
		t.Fatal("vendor fallback")
	}
	p := header.Package{Name: "demo", EVR: "1-1", Arch: "noarch", ClaimedKeyID: "199e2f91fd431d51", Vendor: "Red Hat, Inc."}
	for _, d := range []distribution{{"rhel", "9"}, {"fedora", "45"}, {}} {
		c := component(p, d)
		if (c.Properties[0].Value == "distro") != (d.id == "rhel") || c.Properties[len(c.Properties)-1].Value != p.ClaimedKeyID {
			t.Fatal("unproven distribution or missing hint")
		}
		for _, prop := range c.Properties {
			if prop.Name == "secmon:origin-evidence" && prop.Value != "package_candidate" {
				t.Fatal("unverified key used as evidence of a fix")
			}
		}
	}
}

func TestOrphanSidecarAndDeniedSideSource(t *testing.T) {
	v := newView()
	v.put(traditional+sql+"-wal", []byte{1}, 6)
	if got := read(v.input()); got.Status != "stale" || len(v.opened) != 0 {
		t.Fatal("orphaned WAL", got.Status)
	}
	v = newView()
	v.put(system+sql, synthetic(sql, rpm("demo", false)), 9)
	v.denied = "/etc/os-release"
	v.put("/usr/lib/os-release", []byte("ID=rhel\nVERSION_ID=9"), 8)
	got := read(v.input())
	if got.Status != "read" || len(got.Components) != 1 || strings.Contains(got.Components[0].Purl, "distro") {
		t.Fatal("side failure", got.Status)
	}
}

func TestInputLimits(t *testing.T) {
	for _, kind := range []string{sql, db} {
		for _, tc := range []struct {
			size int64
			want string
		}{
			{0, "invalid"}, {99, "invalid"}, {512<<20 + 1, "too_large"},
		} {
			v := newView()
			p := traditional + kind
			v.put(p, nil, 1)
			info := v.metadata[p]
			info.Size = tc.size
			v.metadata[p] = info
			if got := read(v.input()); got.Status != tc.want || got.Reason != "" || v.bytes != 0 {
				t.Fatal("length guard", got.Status)
			}
		}
		v := newView()
		v.put(system+kind, make([]byte, 4096), 1)
		if got := read(v.input()); got.Status != "unsupported" {
			t.Fatal("unknown format", got.Status)
		}
	}
}
