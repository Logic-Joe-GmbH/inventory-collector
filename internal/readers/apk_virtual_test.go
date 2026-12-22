package readers

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type apkRoot struct {
	fakeRoot
	data string
}

type apkFile struct {
	fakeFile
	path string
}

func (f apkFile) Resolved() string    { return f.path }
func (f apkFile) Info() fsaccess.Info { return fsaccess.Info{Size: f.Size()} }

func (r apkRoot) Open(path string) (io.ReadCloser, error) {
	var data string
	switch path {
	case "/lib/apk/db/installed":
		data = r.data
	case "/etc/os-release":
		data = "ID=alpine\nVERSION_ID=3.25.1\n"
	default:
		return nil, contract.ErrNotExist
	}
	return apkFile{fakeFile{strings.NewReader(data), nil}, path}, nil
}

// Synthetic denominator only. The virtual entry in the middle must not
// hide any earlier or later package, nor alias the plain name.
func TestAPKVirtualRegistry(t *testing.T) {
	var db strings.Builder
	for i := range 44 {
		fmt.Fprintf(&db, "P:sample%d\nV:1-r0\nA:aarch64\n\n", i)
		if i == 22 {
			db.WriteString("P:.sample22\nV:1-r0\nA:aarch64\n\n")
		}
	}
	for _, hidden := range []bool{false, true} {
		r := fixture(t, config.Config{NoNames: hidden})
		for _, spec := range r.slots {
			if spec.Family == "apk" {
				r.slots = []contract.Spec{spec}
				break
			}
		}
		if len(r.slots) != 1 {
			t.Fatal("APK not registered")
		}
		r.open = func(Place, *view) (root, error) { return apkRoot{data: db.String()}, nil }
		for _, place := range []Place{host, {Slot: stringsSlot(), PID: 2}} {
			rows := r.Run(t.Context(), place)
			id := "packages:apk"
			if place.PID != 0 {
				id = "container:" + string(place.Slot) + "/" + id
			}
			if len(rows) != 1 || rows[0].ID != id || rows[0].Status != "read" || rows[0].Skipped != 0 || len(rows[0].Components) != 45 {
				t.Fatal("incomplete APK registry result")
			}
			seen := map[string]bool{}
			for _, c := range rows[0].Components {
				if seen[c.Name] || c.Purl != "pkg:apk/alpine/"+c.Name+"@1-r0?arch=aarch64&distro=alpine-3.25" || c.BOMRef != c.Purl {
					t.Fatal("lost package identity")
				}
				seen[c.Name] = true
			}
			if !seen[".sample22"] || !seen["sample22"] {
				t.Fatal("virtual and ordinary packages must remain distinct")
			}
		}
	}
}
