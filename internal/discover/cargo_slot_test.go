package discover

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/mounts"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cargo"
	slot "github.com/logic-joe-gmbh/inventory-collector/internal/readers/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Use the synthetic process table from the error tests, with both instances
// assigned to the same Compose service.
type cargoList struct {
	*errorView
	copies int
}

func (v cargoList) WithFile(path string, _ contract.Limits, read func(contract.File) error) error {
	if path != slot.List {
		panic("unexpected list path")
	}
	var instances []string
	for i := range v.copies {
		instances = append(instances, fmt.Sprintf(`{"id":"%064x","image":"sample/image:1","image_scope":"local","image_id":"sha256:%064x","identity":{"kind":"compose","project":"sample","role":"app"},"name_verified":false}`, i+2, 7))
	}
	data := fmt.Sprintf(`{"version":2,"generation":"%032x","collected_at":"2026-12-16T08:00:00Z","started_at":"2026-12-16T07:59:59Z","status":"complete","count":%d,"instances":[%s]}`, 1, v.copies, strings.Join(instances, ","))
	return read(errorFile{bytes.NewReader([]byte(data)), v.now})
}

// Substitute only dispatch and file access. The reader runs with the homes
// parsed from this copy's passwd and the actual slot and name policy.
type cargoRegistry struct {
	errorRegistry
	contract.View
	names         *identity.Policy
	name, version string
}

func (r *cargoRegistry) WithFile(path string, _ contract.Limits, read func(contract.File) error) error {
	if path != "/home/sample/.cargo/.crates2.json" {
		panic("unexpected manifest path")
	}
	switch r.version {
	case "denied":
		return contract.ErrUnreadable
	case "missing":
		return contract.ErrNotExist
	}
	data := fmt.Sprintf(`{"installs":{"%s %s (registry+https://github.com/rust-lang/crates.io-index)":{}}}`, r.name, r.version)
	return read(jsFile{errorFile{Reader: bytes.NewReader([]byte(data))}, path})
}

func (r *cargoRegistry) Run(_ context.Context, p readers.Place) []readers.Target {
	if r.version == "no-target" {
		return nil
	}
	spec := cargo.Slot()
	result := spec.Read(contract.Input{Slot: p.Slot, Homes: p.Homes, Files: r, Budget: &errorView{}, Names: r.names})
	if r.version == "missing" && result.Status == "read" && len(result.Components) == 0 {
		// Registry.Run marks a read without a primary file absent.
		result.Status = "absent"
	}
	return []readers.Target{{
		Family: spec.Family, Kind: spec.Kind, ID: "container:" + string(p.Slot) + "/" + spec.Target,
		Slot: p.Slot, Status: result.Status, Skipped: result.Skipped, Components: result.Components,
	}}
}

func TestCargoSlot(t *testing.T) {
	if identity.PublicPackage("cargo", "demo") || !identity.PublicPackage("cargo", "ripgrep") {
		t.Fatal("fixture no longer distinguishes registry evidence from the public list")
	}
	for _, hidden := range []bool{false, true} {
		for _, name := range []string{"demo", "ripgrep"} {
			for _, second := range []string{"single", "same", "change", "denied", "missing", "no-target"} {
				t.Run(fmt.Sprintf("%s/hidden=%t/%s", name, hidden, second), func(t *testing.T) {
					checkCargoSlot(t, hidden, name, second)
				})
			}
		}
	}
}

func checkCargoSlot(t *testing.T, hidden bool, name, second string) {
	t.Helper()
	cfg := &config.Config{NoNames: hidden, Collect: []string{"containers", "tools"}}
	names, err := identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{NoNames: hidden})
	if err != nil {
		t.Fatal(err)
	}
	v := cargoList{&errorView{now: time.Date(2026, 12, 16, 8, 1, 0, 0, time.UTC)}, 2}
	if second == "single" {
		v.copies = 1
	}
	in := contract.Input{Now: v.now, Files: v, Budget: v, Names: names, Slot: identity.Host}
	search := containers.New(containers.Options{
		Enabled: true, Owner: 42, Packages: noPackageProof,
		Passwd: func(readers.Place) ([]byte, error) {
			return []byte("sample:x:1001:1001::/home/sample:/bin/sh\n"), nil
		},
		Source: mounts.Source{
			PIDs: func() ([]int, error) { return []int{1, 2, 3}[:v.copies+1], nil },
			Host: func(_ context.Context, fn func(contract.Input) error) error { return fn(in) },
		},
	})
	result := search.Read(in)
	confirmed := readers.Target{Slot: identity.Host, ID: "containers", Kind: "container_list", Status: result.Status, Reason: result.Reason, Skipped: result.Skipped}
	scan := Scan{Config: cfg}
	report := search.Collect(confirmed, func(p readers.Place) []readers.Target {
		reg := &cargoRegistry{names: names, name: name, version: "1.2.3"}
		if p.PID == 3 && second != "same" {
			reg.version = second
			if second == "change" {
				reg.version = "1.2.4"
			}
		}
		return scan.containerRows(context.Background(), reg, p, names, nil)
	})
	if report.List.Status != "read" || len(report.Slots) != 1 || (*report.List.Slots)[0].Count != v.copies {
		t.Fatal("enumeration", report.List.Status)
	}
	validateReport := func() (Found, error) {
		l, inv, obs := assemble(nil, &Result{Containers: ContainersNotCollected}, cfg, Stamp{Collected: v.now})
		l.KeyID = names.KeyID()
		if err := attachContainers(&inv, report); err != nil {
			t.Fatal(err)
		}
		if err := pack(&inv, l.Applications); err != nil {
			t.Fatal(err)
		}
		return validateWithNames(cfg, l, inv, obs, names)
	}
	found, err := validateReport()
	if err != nil {
		t.Fatal("sender rejected cargo generation", err)
	}
	key := (*report.List.Slots)[0].Key
	id := "container:" + string(key) + "/tools:cargo"
	status, skipped := "read", 0
	want := map[string]string{"1.2.3": "1"}
	switch second {
	case "same":
		want["1.2.3"] = "2"
	case "change":
		want["1.2.4"] = "1"
	case "denied":
		status, skipped = "partial", 1
	case "missing", "no-target":
		status = "partial"
	}
	targetOK := false
	for _, row := range found.Targets {
		if row.ID == id {
			targetOK = row.Status == status && row.Skipped == skipped
		}
	}
	if !targetOK || len(found.Document.Components) != len(want) {
		t.Fatal("lost target, gap or version")
	}
	for _, c := range found.Document.Components {
		props, ok := properties(c)
		if !ok || !strings.HasPrefix(c.BOMRef, id+"/") || !strings.HasSuffix(c.BOMRef, "@"+c.Version) ||
			props["secmon:slot-key"] != string(key) || props["secmon:install-place"] != "container" ||
			want[c.Version] == "" || props["secmon:copy-count"] != want[c.Version] {
			t.Fatal("wrong cargo variant or count")
		}
		delete(want, c.Version)
		if hidden && name == "demo" {
			if c.Name != "private" || c.Purl != "" || strings.Contains(c.BOMRef, name) {
				t.Fatal("registry proof exposed an unlisted package")
			}
		} else if c.Name != name || c.Purl != "pkg:cargo/"+name+"@"+c.Version {
			t.Fatal("lost public coordinate")
		}
	}
	if hidden && name == "demo" {
		// Rebind even the variant hash. The sender must reject the old
		// cleartext projection on its own merits, not for a stale checksum.
		c := &report.Contents[key].Variants[0].Component
		c.Name, c.Purl = name, "pkg:cargo/"+name+"@"+c.Version
		if _, err := validateReport(); err == nil {
			t.Fatal("sender accepted forged cargo name and PURL")
		}
	}
}
