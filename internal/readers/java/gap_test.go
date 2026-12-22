package java

import (
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type interruptedListing struct{ *fixture }

func (v interruptedListing) ReadDir(dir string) ([]string, error) {
	return v.dirs[dir], contract.ErrUnreadable
}

type stoppedMeter struct {
	meter
	stopped bool
}

func (m *stoppedMeter) Active() bool { return !m.stopped }
func (m *stoppedMeter) Reserve(n int64) bool {
	if n == treeCost {
		m.stopped = true
	}
	return m.Active()
}

func TestJavaGapGuards(t *testing.T) {
	for _, name := range []string{"complete", "slot", "close", "directory", "denied", "overlap", "memory"} {
		t.Run(name, func(t *testing.T) {
			v := &fixture{
				dirs:  map[string][]string{"/app": {"lost.jar", "app.jar"}},
				files: map[string]string{"/app/lost.jar": pack(t, mf, "Manifest-Version: 1.0\n"), "/app/app.jar": pack(t, pomName, pomData)},
			}
			in := input(v, true)
			in.Application = "/app"
			switch name {
			case "slot":
				in.Slot = identity.SlotKey(strings.Repeat("a", 64))
			case "close":
				v.fail = true
			case "directory":
				in.Files = interruptedListing{v}
			case "denied":
				in.Files = links{v, contract.ErrDenied}
			case "overlap":
				v.dirs["/app"] = append(v.dirs["/app"], "lost.jar")
			case "memory":
				in.Budget = &stoppedMeter{}
			}
			got := Slot().Read(in)
			if got.Status == "read" || got.Skipped == 0 || (got.JavaTrees != nil) != (name == "complete") {
				t.Fatal("unsafe archive scope")
			}
			if name == "memory" && (got.Status != "truncated" || len(got.Components) != 0) {
				t.Fatal("retained exhausted reader")
			}
			if name == "close" && len(got.Components) != 0 {
				t.Fatal("retained unverified file")
			}
			bait(t, got)
		})
	}
}
