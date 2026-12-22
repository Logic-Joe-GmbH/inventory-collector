package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

func TestInventoryByteLimit(t *testing.T) {
	h := testhost.Build(t, "https://ingest.example.test")
	h.Config["max_body_bytes"] = 32 << 20
	h.WriteConfig(t)
	env := newInvocation(h, nil, "print").env
	env.Version = "0.6.0"
	s := &session{env: env, guard: fsaccess.NewGuard(env.Files)}
	if s.load(h.ConfigPath) != nil || s.cfg.MaxBodyBytes != 16<<20 {
		t.Fatal("configured maximum exceeds the platform limit")
	}
	doc := bom.New()
	// The outer envelope and host data alone make this inventory too big.
	for i := 0; i < 4096; i++ {
		doc.Components = append(doc.Components, bom.Component{BOMRef: fmt.Sprintf("programs/%064x", i), Name: strings.Repeat("a", 3987)})
	}
	initial, err := bom.Encode(doc)
	if err != nil || len(initial) > 16<<20 {
		t.Fatal("oversize source document")
	}
	s.found.Document = doc
	s.found.Targets = []detect.Target{{ID: "programs", Kind: "programs", RefPrefix: "programs/", Status: "read"}}
	s.discoverySetUp = true
	what, _, gaps, err := s.collect()
	if err != nil {
		t.Fatal(err)
	}
	body, err := newEnvelope(env.Version, s.cfg.HostLabel, fixedNow, maxSequence, what, true)
	if err != nil || len(body) > 16<<20 || len(body) < 15<<20 {
		t.Fatal("wrong wire size", len(body))
	}
	if !bytes.Contains(body, []byte(`"no_names":false`)) || !bytes.Contains(body, []byte(`"collect":["applications","cms"`)) {
		t.Fatal("trimmed inventory lost selection")
	}
	for _, gap := range gaps {
		if gap.ID == "programs" && gap.Status == "truncated" && gap.Skipped > 0 && gap.Skipped+strings.Count(string(what.document), "programs/") == 4096 {
			t.Logf("document=%d envelope=%d omitted=%d", len(initial), len(body), gap.Skipped)
			return
		}
	}
	t.Fatal("missing skipped count")
}

func TestInventoryPriorities(t *testing.T) {
	for _, excess := range []int{1, 1500, 2500, 20000} {
		n := 2
		targets := []detect.Target{
			{ID: "discovery", Status: "read"},
			{ID: "lockfile:a:npm", Kind: "lockfile", RefPrefix: "app:a/npm/", Status: "read"},
			{ID: "java_archives:a", Kind: "java_archives", RefPrefix: "java_archives:a/", Status: "read"},
			{ID: "container:a", Kind: "container_slot", Status: "read"},
			{ID: "container:a/programs", Kind: "programs", Status: "read"},
			{ID: "container:b", Kind: "container_slot", Status: "read"},
			{ID: "container:b/programs", Kind: "programs", Status: "read"},
			{ID: "containers", Kind: "container_list", Status: "read", Count: &n, Generation: "list"},
		}
		component := func(ref string) bom.Component {
			return bom.Component{BOMRef: ref, Name: strings.Repeat("x", 1000)}
		}
		doc := bom.New()
		doc.Components = []bom.Component{
			{BOMRef: "app:a", Components: []bom.Component{component("app:a/npm/direct"), component("app:a/npm/transitive")}},
			component("container:a/programs/1"), component("container:a/programs/2"), component("container:b/programs/3"), component("java_archives:a/1"),
		}
		doc.Dependencies = []bom.Dependency{{Ref: "app:a", DependsOn: []string{"app:a/npm/direct"}}}
		found := *doc
		targets = trimInventory(targets, doc, &found, excess)
		if len(doc.Components[0].Components) != 1 || doc.Components[0].Components[0].BOMRef != "app:a/npm/direct" || targets[1].Skipped != 1 {
			t.Fatal("lost direct dependency")
		}
		if (targets[2].Skipped == 1) != (excess >= 1500) {
			t.Fatal("archive priority")
		}
		if excess == 2500 && (targets[3].Skipped != 2 || targets[4].Skipped != 2 || targets[5].Status != "read" || doc.Components[1].BOMRef != "container:b/programs/3") {
			t.Fatal("partial slot or unstable order")
		}
		list := targets[len(targets)-1]
		if excess == 20000 && (list.Status != "truncated" || list.Skipped != 2 || list.Count != nil || len(targets) != 4) ||
			excess < 20000 && (list.Status != "read" || list.Count == nil) {
			t.Fatal("enumeration priority")
		}
	}
}

// Keep the exact envelope accepted by the importer here so the standalone
// Go build can check compatibility using only the files in this module.
func TestLegacy042Envelope(t *testing.T) {
	frozen, err := os.ReadFile("testdata/print-0.4.2.json")
	if err != nil {
		t.Fatal(err)
	}
	var sample struct {
		Collector collectorInfo    `json:"collector"`
		HostLabel string           `json:"host_label"`
		Targets   []detect.Target  `json:"targets"`
		BOM       bom.Document     `json:"bom"`
		HostState detect.HostState `json:"host_state"`
	}
	if err := json.Unmarshal(frozen, &sample); err != nil {
		t.Fatal(err)
	}
	what, err := newContent(sample.Targets, &sample.BOM, sample.HostState)
	if err != nil {
		t.Fatal(err)
	}
	body, err := newEnvelope(sample.Collector.Version, sample.HostLabel, fixedNow, 0, what, true)
	if err != nil || !bytes.Equal(append(body, '\n'), frozen) {
		t.Fatal("0.4.2 envelope changed")
	}
}
