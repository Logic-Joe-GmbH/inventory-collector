package app

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

func currentPrintHost(t *testing.T) *testhost.Host {
	t.Helper()
	h := testhost.Build(t, "https://ingest.example.test")
	delete(h.Config, "container_list") // The pre-0.6 TSV has no slot evidence.
	addCMSInstallations(t, h)
	return h
}

// Keep SystemRoot for both commands. The registry would otherwise open the real host.
// Return the original stdout, including its final newline, for the later paired fixture.
func currentPrint(t *testing.T) []byte {
	t.Helper()
	h := currentPrintHost(t)
	invoke := func(run func(Env) int, args ...string) []byte {
		t.Helper()
		inv := newInvocation(h, nil, args...)
		if inv.env.SystemRoot == "" || inv.env.SystemRoot != h.Root {
			t.Fatal("missing synthetic root")
		}
		inv.env.Version = "0.6.0"
		if run(inv.env) != exitOK {
			t.Fatalf("%s failed", args[0])
		}
		assertNoBaitOpened(t, h, inv.files)
		assertNoMarker(t, h, "stdout", inv.stdout.Bytes())
		assertNoMarker(t, h, "stderr", inv.stderr.Bytes())
		lock := filepath.Join(h.Root, "srv/website/current/package-lock.json")
		if slices.Contains(inv.files.open, lock) != (args[0] == "discover") {
			t.Fatal("only discovery must open the configured npm lockfile")
		}
		for _, path := range []string{h.TokenFile, h.LogFile, h.StateFile} {
			if slices.Contains(inv.files.open, path) {
				t.Fatal("opened sender data")
			}
		}
		return inv.stdout.Bytes()
	}
	invoke(activate, "discover")
	raw := invoke(Run, "print")
	pretty := invoke(Run, "print", "--pretty")
	for _, path := range []string{h.LogFile, h.StateFile} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("unexpected sender state or log")
		}
	}
	var compact bytes.Buffer
	if json.Compact(&compact, pretty) != nil || !bytes.Equal(append(compact.Bytes(), '\n'), raw) {
		t.Fatal("pretty preview differs from print")
	}
	for _, local := range []string{h.Root, "/srv/", "express-lite>ms", "string-width-cjs", "packages/shop", "registry.npmjs.org", "js_proof", "configured_source"} {
		if bytes.Contains(raw, []byte(local)) {
			t.Fatal("local data in print")
		}
	}
	return raw
}

// The importer reads these exact bytes. Only the current fixture can be refreshed.
func TestPrintCurrentGolden(t *testing.T) {
	raw := currentPrint(t)
	golden := testhost.Testdata("print.golden.json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(golden, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, want) {
		t.Fatalf("print differs from %s (UPDATE_GOLDEN=1 rewrites it)", golden)
	}
}

func TestPrintCurrentWithoutDiscovery(t *testing.T) {
	out := jsPrint(t, currentPrintHost(t))
	if out.Collector.KeyID != "" {
		t.Fatal("key source without discovery")
	}
	npm := printedNPMTarget(t, out)
	checkJSDirect(t, out, npm, 2, "2.1.3")
	t.Logf("without discovery npm=%s skipped=%d reasons=%v", npm.Status, npm.Skipped, npm.Reasons)
}

func printedNPMTarget(t *testing.T, out jsOutput) detect.Target {
	t.Helper()
	var npm detect.Target
	for _, target := range out.Targets {
		if target.ID == "lockfile:website:npm" {
			if npm.ID != "" {
				t.Fatal("duplicate npm target")
			}
			npm = target
		}
	}
	if npm.Kind != detect.KindLockfile || npm.RefPrefix != "app:website/npm/" || npm.Ref != "" {
		t.Fatal("missing or misplaced npm target")
	}
	return npm
}

func TestPrintCurrent(t *testing.T) {
	raw := currentPrint(t)
	if !bytes.Equal(raw, currentPrint(t)) {
		t.Fatal("independent discoveries of the same fixture produced different bytes")
	}
	var out jsOutput
	var body envelope
	if json.Unmarshal(raw, &out) != nil || json.Unmarshal(raw, &body) != nil {
		t.Fatal("invalid print")
	}
	hashed := `{"targets":` + string(body.Targets) + `,"bom":` + string(body.BOM) + `}`
	if bom.Checksum([]byte(hashed)) != body.ContentSHA256 || bytes.Contains(raw, []byte(`"sequence":`)) {
		t.Fatal("invalid content checksum or unexpected sender sequence")
	}
	var state struct {
		Kernel json.RawMessage `json:"running_kernel"`
		Reboot json.RawMessage `json:"reboot_required"`
	}
	if json.Unmarshal(body.HostState, &state) != nil {
		t.Fatal("missing host state")
	}
	stateHash := `{"running_kernel":` + string(state.Kernel) + `,"reboot_required":` + string(state.Reboot) + `}`
	if bom.Checksum([]byte(stateHash)) != body.HostStateSHA256 {
		t.Fatal("invalid host state checksum")
	}
	names, err := identity.New(bytes.Repeat([]byte("s"), 32), identity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := out.Collector
	if body.SchemaVersion != "2" || c.Name != "inventory-collector" || c.Version != "0.6.0" ||
		c.KeyID == "" || c.KeyID != names.KeyID() || c.NoNames == nil || *c.NoNames ||
		c.Collect == nil || !slices.Contains(*c.Collect, "applications") {
		t.Fatal("missing current discovery identity or selection")
	}
	key, err := names.Instance("npm", identity.Host, "/srv/website/current", "express-lite>ms")
	if err != nil {
		t.Fatal(err)
	}
	npm := printedNPMTarget(t, out)
	if npm.Status != detect.StatusRead || npm.Skipped != 0 || len(npm.Reasons) != 0 {
		t.Fatal("incomplete verified npm target", npm.Status, npm.Skipped)
	}
	// Only the nested installation needs a key. The default one stays visible.
	want := map[string][]string{"2.0.0": {string(key)}, "2.1.3": nil}
	for _, root := range out.BOM.Components {
		for _, child := range root.Components {
			if child.Name != "ms" || root.BOMRef != "app:website" {
				continue
			}
			var keys []string
			for _, p := range child.Properties {
				if p.Name == detect.PropInstanceKey {
					keys = append(keys, p.Value)
				}
			}
			expected, ok := want[child.Version]
			if !ok || child.BOMRef != npm.RefPrefix+"ms@"+child.Version || !slices.Equal(keys, expected) {
				t.Fatal("duplicate or wrongly bound ms installation")
			}
			delete(want, child.Version)
		}
	}
	if len(want) != 0 {
		t.Fatal("missing ms installation")
	}
	t.Logf("with discovery npm=%s skipped=%d discovery=%q containers=%q", npm.Status, npm.Skipped, out.status("discovery"), out.status("containers"))
	t.Logf("print bytes=%d sha256=%s content_sha256=%s", len(raw), bom.Checksum(raw), body.ContentSHA256)
}
