package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
)

// Synthetic roots have no container reader. Supply its targets through the
// actual generation files, including the reference checked by Store.Load.
func addContainerTargets(t *testing.T, h *discoveryHost, targets []detect.Target) {
	t.Helper()
	addContainerTargetsAt(t, h, targets, fixedNow)
}

func addContainerTargetsAt(t *testing.T, h *discoveryHost, targets []detect.Target, started time.Time) {
	t.Helper()
	dir := filepath.Join(h.dir, "current")
	file := filepath.Join(dir, "inventory.json")
	before, err := os.ReadFile(file)
	var inv struct {
		discover.Stamp
		Targets    []detect.Target           `json:"targets"`
		Components json.RawMessage           `json:"components"`
		Source     *discover.ContainerSource `json:"container_source,omitempty"`
		JSProof    string                    `json:"js_proof,omitempty"`
	}
	if err != nil || json.Unmarshal(before, &inv) != nil {
		t.Fatal("invalid source inventory")
	}
	inv.Targets = append(inv.Targets, targets...)
	for _, target := range targets {
		if target.ID == "containers" && target.Generation != "" && !started.IsZero() {
			inv.Source = &discover.ContainerSource{Generation: target.Generation, Started: started}
		}
	}
	after, err := json.Marshal(inv)
	if err != nil || os.WriteFile(file, after, 0640) != nil {
		t.Fatal("cannot extend inventory")
	}
	ref := func(data []byte) []byte {
		return []byte(fmt.Sprintf(`"inventory":{"bytes":%d,"sha256":"%s"}`, len(data), bom.Checksum(data)))
	}
	file = filepath.Join(dir, "applications.json")
	manifest, err := os.ReadFile(file)
	if err != nil || !bytes.Contains(manifest, ref(before)) || os.WriteFile(file, bytes.Replace(manifest, ref(before), ref(after), 1), 0640) != nil {
		t.Fatal("cannot update inventory reference")
	}
}

func TestContainerGapsReachPreviewAndDelivery(t *testing.T) {
	for _, mode := range []string{"implicit", "explicit", "legacy-list", "missing-list", "disabled", "forged"} {
		t.Run(mode, func(t *testing.T) {
			server := newReceiver(t, nil)
			h := buildDiscoveryHostAt(t, server.server.URL)
			if mode != "legacy-list" {
				delete(h.Config, "container_list")
			}
			switch mode {
			case "disabled", "forged":
				h.Config["collect"] = []string{}
			case "explicit":
				h.Config["collect"] = []string{"containers"}
			}
			h.WriteConfig(t)
			if activate(newInvocation(h.Host, nil, "discover").env) != exitOK {
				t.Fatal("discovery")
			}

			list := detect.Target{ID: "containers", Kind: detect.KindContainerList, Status: "not_collected"}
			var details []detect.Target
			switch mode {
			case "disabled":
			case "missing-list":
				list.Reasons = []string{"no_container_list"}
			default:
				count := 5
				slots := []detect.ContainerSlot{}
				list.Status, list.Count = "read", &count
				list.Generation, list.Slots, list.Unassigned = strings.Repeat("c", 32), &slots, &[]detect.Unassigned{}
				for i := 1; i <= count; i++ {
					key := fmt.Sprintf("%064x", i)
					slots = append(slots, detect.ContainerSlot{Key: key, Count: 1, Images: []string{strings.Repeat("a", 64)}})
					id := "container:" + key
					details = append(details, detect.Target{ID: id, Kind: "container_slot", Status: "not_collected", RefPrefix: id + "/", Reasons: []string{"mount_skipped"}})
				}
				child := details[0].ID + "/packages"
				details = append(details, detect.Target{ID: child, Kind: "package_database", Status: "not_collected", RefPrefix: child + "/", Skipped: 1, Reasons: []string{"mount_skipped"}})
			}
			want := append([]detect.Target{list}, details...)
			addContainerTargets(t, h, want)
			if mode == "forged" {
				// Explicitly disabled. Even with a valid hash the asserted
				// enumeration must not reach the platform.
				want = []detect.Target{{ID: "containers", Kind: detect.KindContainerList, Status: "not_collected"}}
			}
			for _, args := range [][]string{{"print"}, {"print", "--pretty"}, {"run"}} {
				inv := newInvocation(h.Host, server.roots(), args...)
				if Run(inv.env) != exitOK {
					t.Fatal("command failed", args)
				}
				data := inv.stdout.Bytes()
				if args[0] == "run" {
					if len(server.requests()) != 1 || server.requests()[0].Path != "POST /v1/snapshots" {
						t.Fatal("unexpected request")
					}
					data = server.requests()[0].Body
				}
				var body struct {
					Targets []detect.Target `json:"targets"`
				}
				if json.Unmarshal(data, &body) != nil {
					t.Fatal("invalid envelope")
				}
				got := map[string]detect.Target{}
				for _, target := range body.Targets {
					if target.ID == "discovery" && (target.Status == "invalid") != (mode == "forged") {
						t.Fatal("unexpected discovery status", target.Status)
					}
					if target.ID == "containers" || strings.HasPrefix(target.ID, "container:") {
						if _, duplicate := got[target.ID]; duplicate {
							t.Fatal("duplicate container target")
						}
						got[target.ID] = target
					}
				}
				if len(got) != len(want) {
					t.Fatal(args, "container target count", len(got), "want", len(want))
				}
				for _, target := range want {
					if !reflect.DeepEqual(got[target.ID], target) {
						t.Fatal(args, "lost status, binding, count or reason", target.Kind)
					}
				}
			}
		})
	}
}
