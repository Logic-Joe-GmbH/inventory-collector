package discover

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/apk"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type apkView struct {
	contract.View
	db string
}

type apkInputFile struct {
	errorFile
	path string
}

func (f apkInputFile) Resolved() string { return f.path }
func (v apkView) Active() bool          { return true }
func (v apkView) Reserve(int64) bool    { return true }
func (v apkView) Release(int64)         {}

func (v apkView) Stat(string) (fsaccess.Info, error) {
	return fsaccess.Info{}, contract.ErrNotExist
}

func (v apkView) ReadDir(string) ([]string, error) {
	return nil, contract.ErrNotExist
}

func (v apkView) WithFile(p string, _ contract.Limits, read func(contract.File) error) error {
	var text string
	switch p {
	case "/lib/apk/db/installed":
		text = v.db
	case "/etc/os-release":
		text = "ID=alpine\nVERSION_ID=3.25.1\n"
	default:
		return contract.ErrNotExist
	}
	return read(apkInputFile{errorFile{Reader: bytes.NewReader([]byte(text))}, p})
}

func TestAPKVirtualProjection(t *testing.T) {
	// Reconstruct the shape, not the contents, of a 45-record database.
	var db strings.Builder
	for i := range 44 {
		fmt.Fprintf(&db, "P:sample%d\nV:1-r0\nA:aarch64\n\n", i)
	}
	db.WriteString("P:.demo+deps\nV:20261210.123456\nA:noarch\nD:sample0\nT:BAIT\nF:opt/BAIT\nR:BAIT\n\n")
	v := apkView{db: db.String()}
	for _, hidden := range []bool{false, true} {
		cfg := &config.Config{NoNames: hidden, Collect: []string{"containers"}}
		names, err := cfg.Names(bytes.Repeat([]byte{7}, 32), nil)
		if err != nil {
			t.Fatal(err)
		}
		key := identity.SlotKey(strings.Repeat("a", 64))
		id := "container:" + string(key)
		stamp := Stamp{Generation: "gen-0123456789abcdef", Collected: time.Unix(1800000000, 0).UTC()}
		l, inv, obs := assemble(nil, &Result{Containers: ContainersNotCollected}, cfg, stamp)
		result := apk.Slot().Read(contract.Input{Slot: key, Names: names, Files: v, Budget: v})
		if result.Status != "read" || result.Skipped != 0 || len(result.Components) != 45 {
			t.Fatalf("reader %s %d/45", result.Status, len(result.Components))
		}
		row := readers.Target{Slot: key, ID: id + "/packages:apk", Kind: detect.KindPackageDatabase, Status: result.Status}
		content := containers.Contents{Targets: []readers.Target{row}}
		for _, c := range result.Components {
			content.Variants = append(content.Variants, containers.Variant{Target: row.ID, Component: c, Count: 1})
		}
		count := 1
		slots := []containers.Slot{{Key: key, Count: count, Images: []identity.ImageKey{identity.ImageKey(strings.Repeat("b", 64))}}}
		report := containers.Report{
			List:     containers.Target{ID: "containers", Kind: "container_list", Status: "read", Generation: strings.Repeat("c", 32), Count: &count, Slots: &slots, Unassigned: &[]containers.Gap{}},
			Slots:    []containers.Target{{ID: id, Kind: "container_slot", Status: "read", Prefix: id + "/"}},
			Contents: map[identity.SlotKey]containers.Contents{key: content},
		}
		if attachContainers(&inv, report) != nil || pack(&inv, nil) != nil {
			t.Fatal("container projection failed")
		}
		encode := func(value any) []byte {
			t.Helper()
			data, err := json.Marshal(value)
			if err != nil || bytes.Contains(data, []byte("BAIT")) {
				t.Fatal("unsafe output")
			}
			return data
		}
		ib, ob := encode(inv), encode(obs)
		l.Inventory, l.Observations = ref(ib), ref(ob)
		f, err := (Store{Now: stamp.Collected}).decode(cfg, stamp.Generation, encode(l), ib, ob)
		if err != nil || len(f.Targets) != 3 || f.Targets[2].ID != row.ID || f.Targets[2].Status != "read" {
			t.Fatal("generation rejected or incomplete", err)
		}
		var doc bom.Document
		wire, err := bom.Encode(f.Document)
		if err != nil || bytes.Contains(wire, []byte("BAIT")) || json.Unmarshal(wire, &doc) != nil || len(doc.Components) != 45 {
			t.Fatal("wrong output denominator")
		}
		const url = "pkg:apk/alpine/.demo%2Bdeps@20261210.123456?arch=noarch&distro=alpine-3.25"
		seen := map[string]bool{}
		for _, c := range doc.Components {
			props, ok := properties(c)
			if !ok || seen[c.Name] || props["secmon:slot-key"] != string(key) || !strings.HasSuffix(c.BOMRef, "/"+c.Purl) {
				t.Fatal("invalid package identity")
			}
			seen[c.Name] = true
			if c.Name == ".demo+deps" {
				if c.Purl != url || props[detect.PropPackageOrigin] != "unknown" || props[detect.PropOriginEvidence] != "" {
					t.Fatal("virtual package changed")
				}
			} else if c.Purl != "pkg:apk/alpine/"+c.Name+"@1-r0?arch=aarch64&distro=alpine-3.25" || props[detect.PropOriginEvidence] != "image_package_db" {
				t.Fatal("ordinary package changed")
			}
		}
		if !seen[".demo+deps"] {
			t.Fatal("virtual package lost")
		}
		t.Logf("no_names=%t reader=45/45 output=45/45", hidden)
	}
}

func TestAPKVirtualBoundary(t *testing.T) {
	const url = "pkg:apk/alpine/.group@1-r0?arch=aarch64&distro=alpine-3.25"
	c := bom.Component{Type: "library", Name: ".group", Version: "1-r0", Purl: url, BOMRef: url,
		Properties: []bom.Property{{Name: detect.PropPackageOrigin, Value: "unknown"}}}
	if !databaseComponent(c, "packages:apk") {
		t.Fatal("installed virtual package rejected")
	}
	for id, eco := range map[string]string{"packages": "deb", "packages:rpm": "rpm"} {
		bad := c
		bad.Purl = strings.Replace(url, "pkg:apk/", "pkg:"+eco+"/", 1)
		bad.BOMRef = bad.Purl
		if databaseComponent(bad, id) {
			t.Fatal("accepted leading dot for", eco)
		}
	}
	for _, purl := range []string{
		url + "&upstream=.source", url + "&epoch=1", url + "&arch=x", url + "#file",
		strings.Replace(url, "aarch64", ".arch", 1), strings.Replace(url, "alpine/", "foreign/", 1),
		strings.Replace(url, ".group", "group", 1), strings.Replace(url, "3.25", "3.25.1", 1),
	} {
		bad := c
		bad.Purl, bad.BOMRef = purl, purl
		if databaseComponent(bad, "packages:apk") {
			t.Fatal("accepted forged coordinate")
		}
	}
	for _, claim := range []bom.Property{
		{Name: detect.PropPackageOrigin, Value: "distro"},
		{Name: detect.PropOriginEvidence, Value: "image_package_db"},
		{Name: detect.PropOriginEvidence, Value: "exact_version"},
		{Name: detect.PropOriginRepository, Value: "main"},
	} {
		bad := c
		bad.Properties = []bom.Property{claim}
		if claim.Name != detect.PropPackageOrigin {
			bad.Properties = append(bad.Properties, c.Properties...)
		}
		if databaseComponent(bad, "packages:apk") {
			t.Fatal("accepted forged virtual origin")
		}
	}
}
