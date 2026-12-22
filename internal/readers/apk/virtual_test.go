package apk

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const virtualDB = "P:.example\nV:2.1-r1\nA:x86_64\nD:example\nT:BAIT\n\n"

func TestVirtualInstalled(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		for _, slot := range []identity.SlotKey{identity.Host, identity.SlotKey(strings.Repeat("a", 64))} {
			v, in := newFixture(t, hidden)
			in.Slot = slot
			for _, indexed := range []bool{false, true} {
				if indexed {
					v.files[indexPath] = indexFixture(t, metadata+"\n")
				}
				v.files[database] = []byte(dbText)
				ordinary := read(in)
				v.files[database] = []byte(dbText + virtualDB)
				got := read(in)
				if got.Status != "read" || got.Skipped != 0 || len(got.Components) != 2 {
					t.Fatalf("installed %s %d/2", got.Status, len(got.Components))
				}
				if !reflect.DeepEqual(got.Components[:1], ordinary.Components) {
					t.Fatal("ordinary package changed")
				}
				const url = "pkg:apk/alpine/.example@2.1-r1?arch=x86_64&distro=alpine-3.25"
				want := contract.Component{Type: "library", Name: ".example", Version: "2.1-r1", BOMRef: url, Purl: url,
					Properties: []contract.Property{{Name: "secmon:package-origin", Value: "unknown"}}}
				data, err := json.Marshal(got)
				if err != nil || bytes.Contains(data, []byte("BAIT")) || !reflect.DeepEqual(got.Components[1], want) {
					t.Fatal("incorrect virtual package or unproven origin")
				}
				paths, err := owned(in, []string{"/usr/bin/agent", "/usr/bin/other"})
				if err != nil || !slices.Equal(paths, []string{"/usr/bin/agent"}) {
					t.Fatal("lost file ownership")
				}
			}
		}
	}
}

func TestVirtualInstalledBounds(t *testing.T) {
	v, in := newFixture(t, false)
	for _, name := range []string{".a", ".helper+group", "." + strings.Repeat("a", 127)} {
		v.files[database] = []byte(strings.Replace(virtualDB, ".example", name, 1))
		got := read(in)
		if got.Status != "read" || len(got.Components) != 1 || got.Components[0].Name != name {
			t.Fatal("lost installed name")
		}
	}
	for _, name := range []string{".", "..", "..group", ".-group", "./group", ".dir/group", ".dir/../group", ".a%2Fb", ".a?arch=x", ".a\x00", ".a b", "." + strings.Repeat("a", 128)} {
		v.files[database] = []byte(dbText + strings.Replace(virtualDB, ".example", name, 1))
		got := read(in)
		if got.Status != "invalid" || len(got.Components) != 0 {
			t.Fatalf("invalid installed name accepted: %q", name)
		}
	}
	for _, bad := range []string{
		"o:.example", "A:.arch", "V:.2", "F:usr/../etc", "F:../tmp", "F:usr/bin\nR:..", "F:usr/bin\nR:dir/file",
	} {
		v.files[database] = []byte(dbText + strings.Replace(virtualDB, "D:example", bad, 1))
		if got := read(in); got.Status != "invalid" || len(got.Components) != 0 {
			t.Fatal("accepted invalid field", bad)
		}
	}
	v.files[database] = []byte(dbText + virtualDB + virtualDB)
	if got := read(in); got.Status != "invalid" || len(got.Components) != 0 {
		t.Fatal("accepted duplicate virtual package")
	}
	if status := indexRecords(in, []byte(virtualDB), func(record) string { return "" }); status != "invalid" {
		t.Fatal("installed name accepted in APKINDEX")
	}
}
