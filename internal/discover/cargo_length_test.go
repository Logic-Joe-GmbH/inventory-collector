package discover

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/mounts"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cargo"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/programs"
)

// Minimal ELF with a compressed .dep-v0 section, as in cargo/cargo_test.go.
func cargoELF(t *testing.T, data string) []byte {
	t.Helper()
	var compressed bytes.Buffer
	w := zlib.NewWriter(&compressed)
	if _, err := w.Write([]byte(data)); err != nil || w.Close() != nil {
		t.Fatal("zlib")
	}
	h := make([]byte, 288)
	copy(h, "\x7fELF\x02\x01\x01")
	u := binary.LittleEndian
	u.PutUint64(h[40:], 64)
	u.PutUint16(h[58:], 64)
	u.PutUint16(h[60:], 3)
	u.PutUint16(h[62:], 1)
	u.PutUint32(h[132:], 3)
	u.PutUint64(h[152:], 256)
	u.PutUint64(h[160:], 32)
	copy(h[256:], "\x00.dep-v0\x00")
	u.PutUint32(h[192:], 1)
	u.PutUint32(h[196:], 1)
	u.PutUint64(h[216:], 288)
	u.PutUint64(h[224:], uint64(compressed.Len()))
	return append(h, compressed.Bytes()...)
}

type cargoExecutable struct{ jsFile }

func (f cargoExecutable) Info() fsaccess.Info {
	return fsaccess.Info{Dev: 1, Ino: 2, Mode: 0755, Nlink: 1, Size: f.Size()}
}

type cargoProgramView struct {
	*errorView
	data []byte
}

func (v cargoProgramView) ChecksumRemaining() int64 { return int64(len(v.data)) }
func (v cargoProgramView) WithFile(path string, _ contract.Limits, read func(contract.File) error) error {
	return read(cargoExecutable{jsFile{errorFile{Reader: bytes.NewReader(v.data)}, path}})
}

// Keep a second, valid release of the same crate in the same file.
func cargoLengthTarget(t *testing.T, in contract.Input, audit bool, version, source string) readers.Target {
	t.Helper()
	spec := cargo.Slot()
	var result contract.Result
	if audit {
		spec = programs.Slot()
		const path = "/opt/sample/app"
		data := fmt.Sprintf(`{"format":2,"packages":[{"name":"ripgrep","version":"1.2.3","source":"crates.io"},{"name":"ripgrep","version":%q,"source":%q}]}`, version, source)
		view := cargoProgramView{&errorView{}, cargoELF(t, data)}
		in.Files, in.Budget = view, view
		name, err := in.Names.Local(identity.Program, in.Slot, path, identity.Verified)
		if err != nil {
			t.Fatal(err)
		}
		in.Programs = []contract.Program{{Key: string(name.Key), Path: path, Resolved: path, Device: 1, Inode: 2}}
		result = spec.Finalize(in, spec.Read(in).Unproven)
	} else {
		const registry = "registry+https://github.com/rust-lang/crates.io-index"
		if source == "crates.io" {
			source = registry
		}
		data := fmt.Sprintf(`{"installs":{"ripgrep 1.2.3 (%s)":{},"ripgrep %s (%s)":{}}}`, registry, version, source)
		in.Homes = []string{"/home/sample"}
		in.Files = jsView{path: "/home/sample/.cargo/.crates2.json", data: data}
		result = spec.Read(in)
	}
	id := spec.Target
	if in.Slot != identity.Host {
		id = "container:" + string(in.Slot) + "/" + id
	}
	return readers.Target{Slot: in.Slot, Family: spec.Family, ID: id, Kind: spec.Kind, Status: result.Status, Skipped: result.Skipped, Components: result.Components}
}

func TestCargoVersionLength(t *testing.T) {
	for _, tc := range []struct {
		version, source string
	}{
		{"1.0.0-rc." + strings.Repeat("1", 55), "crates.io"},
		{"1.0.0+" + strings.Repeat("x", 58), "crates.io"},
		{"1.0.0-rc." + strings.Repeat("1", 56), "crates.io"},
		{"1.0.0+" + strings.Repeat("x", 60), "crates.io"},
		{"1.0.0+" + strings.Repeat("x", 122), "crates.io"},
		{"1.0.0+" + strings.Repeat("x", 122), "local"},
	} {
		for _, hidden := range []bool{false, true} {
			for _, audit := range []bool{false, true} {
				for _, slot := range []bool{false, true} {
					id := fmt.Sprintf("length=%d/%s/build=%t/hidden=%t/audit=%t/slot=%t", len(tc.version), tc.source, strings.Contains(tc.version, "+"), hidden, audit, slot)
					t.Run(id, func(t *testing.T) {
						checkCargoVersion(t, tc.version, tc.source, hidden, audit, slot)
					})
				}
			}
		}
	}
}

func checkCargoVersion(t *testing.T, version, source string, hidden, audit, slot bool) {
	t.Helper()
	cfg := &config.Config{NoNames: hidden, Collect: []string{"containers", "tools", "programs"}}
	names, err := cfg.Names(bytes.Repeat([]byte{1}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	v := cargoList{&errorView{now: time.Date(2026, 12, 16, 8, 1, 0, 0, time.UTC)}, 1}
	in := contract.Input{Now: v.now, Files: v, Budget: v, Slot: identity.Host, Names: names}
	stamp := Stamp{Generation: "gen-0123456789abcdef", Collected: v.now}
	l, inv, obs := assemble(nil, &Result{Containers: ContainersNotCollected}, cfg, stamp)
	l.KeyID = names.KeyID()
	var target readers.Target
	if slot {
		search := containers.New(containers.Options{Enabled: true, Owner: 42, Packages: noPackageProof, Source: mounts.Source{
			PIDs: func() ([]int, error) { return []int{1, 2}, nil },
			Host: func(_ context.Context, fn func(contract.Input) error) error { return fn(in) },
		}})
		r := search.Read(in)
		confirmed := readers.Target{Slot: identity.Host, ID: "containers", Kind: "container_list", Status: r.Status, Reason: r.Reason, Skipped: r.Skipped}
		report := search.Collect(confirmed, func(p readers.Place) []readers.Target {
			copy := in
			copy.Slot = p.Slot
			target = cargoLengthTarget(t, copy, audit, version, source)
			return []readers.Target{target}
		})
		if report.List.Status != "read" || len(report.Slots) != 1 || attachContainers(&inv, report) != nil {
			t.Fatal("container projection")
		}
	} else {
		target = cargoLengthTarget(t, in, audit, version, source)
		if retry, err := attachReaders(&l, &inv, []readers.Target{target}, names, readers.Place{Slot: identity.Host}); err != nil || retry {
			t.Fatal("host projection", err)
		}
	}
	if err := pack(&inv, nil); err != nil {
		t.Fatal(err)
	}
	encode := func(value any) []byte {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	ib, ob := encode(inv), encode(obs)
	l.Inventory, l.Observations = ref(ib), ref(ob)
	found, err := (Store{Now: v.now}).decode(cfg, stamp.Generation, encode(l), ib, ob)
	if err != nil {
		t.Fatal("sender rejected cargo generation", err)
	}
	status, skipped := "read", 0
	want := map[string]string{"1.2.3": "ripgrep"}
	switch {
	case source != "crates.io" || hidden && (len(version) > 64 || strings.Contains(version, "+")):
		want[""] = "private"
	case len(version) > 64:
		status, skipped = "partial", 1
	default:
		want[version] = "ripgrep"
	}
	ok := false
	for _, row := range found.Targets {
		if row.ID == target.ID {
			ok = row.Status == status && row.Skipped == skipped
		}
	}
	leaves := found.Document.Components
	if audit {
		if len(leaves) != 1 || len(leaves[0].Hashes) != 1 {
			t.Fatal("lost program or checksum")
		}
		leaves = leaves[0].Components
	}
	if !ok || len(leaves) != len(want) {
		t.Fatal("wrong cargo coverage or count", target.Status, target.Skipped, len(leaves))
	}
	for _, c := range leaves {
		purl := ""
		if c.Version != "" {
			purl = "pkg:cargo/ripgrep@" + strings.ReplaceAll(c.Version, "+", "%2B")
		}
		if want[c.Version] != c.Name || c.Purl != purl || !strings.HasPrefix(c.BOMRef, target.ID+"/") {
			t.Fatal("changed cargo coordinate")
		}
		delete(want, c.Version)
	}
}
