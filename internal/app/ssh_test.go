package app

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

// Exercise the installed command (empty SystemRoot) with only fixture data.
// The absolute paths in the configuration already point into the fixture.
type sshFiles struct {
	*recordingFS
	root   string
	denied string
}

func (f sshFiles) path(path string) string {
	for _, prefix := range []string{"/etc/", "/usr/", "/var/", "/run/", "/proc/"} {
		if strings.HasPrefix(path, prefix) {
			return filepath.Join(f.root, path)
		}
	}
	return path
}

func (f sshFiles) Stat(path string) (fsaccess.Info, error) {
	if path == f.denied {
		return fsaccess.Info{}, os.ErrPermission
	}
	return f.recordingFS.Stat(f.path(path))
}

func (f sshFiles) Open(path string) (io.ReadCloser, error) {
	return f.recordingFS.Open(f.path(path))
}

func (f sshFiles) ReadDir(path string) ([]string, error) {
	return f.recordingFS.ReadDir(f.path(path))
}

func sshInvocation(h *testhost.Host, args ...string) invocation {
	inv := newInvocation(h, nil, args...)
	inv.env.Version, inv.env.SystemRoot = "0.6.0", ""
	inv.env.Files = sshFiles{recordingFS: inv.files, root: h.Root}
	// A missing fixture store must never open the build host's store.
	if _, ok := h.Config["discovery_dir"]; !ok {
		inv.env.Store = func(string, time.Time) (discover.Store, error) {
			return discover.Store{}, os.ErrPermission
		}
	}
	return inv
}

func sshInventory(t *testing.T, h *testhost.Host, inv invocation) map[string]detect.Target {
	t.Helper()
	if Run(inv.env) != exitOK {
		t.Fatal(inv.stderr)
	}
	out := inv.stdout.Bytes()
	var body struct {
		Targets []detect.Target
	}
	if json.Unmarshal(out, &body) != nil || len(body.Targets) == 0 {
		t.Fatal("missing inventory")
	}
	assertNoMarker(t, h, "print", out)
	assertNoMarker(t, h, "stderr", inv.stderr.Bytes())
	for _, key := range []string{"\"sequence\":", "\"observations\":", "container:", "web-1", "valkey/valkey"} {
		if bytes.Contains(out, []byte(key)) || strings.Contains(inv.stderr.String(), key) {
			t.Fatalf("unexpected %s", key)
		}
	}
	for _, path := range []string{h.TokenFile, h.StateFile, h.LogFile} {
		if slices.Contains(inv.files.open, path) {
			t.Fatal("preview opened sender data")
		}
	}
	targets := map[string]detect.Target{}
	for _, target := range body.Targets {
		if _, exists := targets[target.ID]; exists {
			t.Fatal("duplicate target", target.ID)
		}
		targets[target.ID] = target
	}
	if targets["packages"].Status != detect.StatusRead || targets["os-release"].Status != detect.StatusRead {
		t.Fatal("lost direct data")
	}
	return targets
}

func TestSSHDirectInventory(t *testing.T) {
	h := testhost.Build(t, "https://ingest.example.test")
	delete(h.Config, "container_list")
	h.WriteConfig(t)
	for _, args := range [][]string{{"print"}, {"print", "--pretty"}} {
		// The existing manual host path supplies the pre-discovery envelope.
		want := sshInvocation(h, args...)
		want.env.SystemRoot = h.Root
		sshInventory(t, h, want)
		inv := sshInvocation(h, args...)
		got := sshInventory(t, h, inv)
		t.Logf("%v bytes=%d sha256=%s discovery=%s containers=%s", args, inv.stdout.Len(), bom.Checksum(inv.stdout.Bytes()), got["discovery"].Status, got["containers"].Status)
		if got["discovery"].ID != "" || got["containers"].ID != "" || strings.Contains(inv.stderr.String(), "cannot validate discovery") ||
			!bytes.Equal(inv.stdout.Bytes(), want.stdout.Bytes()) || !bytes.Equal(inv.stderr.Bytes(), want.stderr.Bytes()) {
			t.Fatal("SSH changed the direct inventory", inv.stderr)
		}
	}
}

func TestSSHLegacyList(t *testing.T) {
	for _, tc := range []struct {
		mode, status string
		open         bool
	}{
		{"configured", "partial", true},
		{"no_names", "partial", true},
		{"empty", "partial", true},
		{"missing", "absent", true},
		{"directory", "unreadable", true},
		{"oversize", "too_large", true},
		{"reserved", "unreadable", false},
		{"off", "not_collected", false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			h := testhost.Build(t, "https://ingest.example.test")
			path := h.Config["container_list"].(string)
			switch tc.mode {
			case "no_names":
				h.Config["no_names"] = true
			case "empty":
				writeFile(t, path, "")
			case "missing":
				path += ".missing"
			case "directory":
				path = filepath.Dir(path)
			case "oversize":
				writeFile(t, path, strings.Repeat("x", 4<<20+1))
			case "reserved":
				path = h.TokenFile
			case "off":
				h.Config["discovery_off"] = true
			}
			h.Config["container_list"] = path
			h.WriteConfig(t)
			for _, args := range [][]string{{"print"}, {"print", "--pretty"}} {
				inv := sshInvocation(h, args...)
				got := sshInventory(t, h, inv)
				want := detect.Target{ID: "containers", Kind: detect.KindContainerList, Status: tc.status}
				if got["discovery"].ID != "" || !reflect.DeepEqual(got["containers"], want) || slices.Contains(inv.files.open, path) != tc.open {
					t.Fatalf("wrong legacy projection: %+v", got["containers"])
				}
				if tc.mode == "no_names" {
					for _, name := range []string{"website", "shop-frontend", "sys_shop_staging"} {
						if strings.Contains(inv.stdout.String(), name) || strings.Contains(inv.stderr.String(), name) {
							t.Fatal("named application in anonymous inventory")
						}
					}
				}
			}
		})
	}
}

func TestSSHRequiresDiscovery(t *testing.T) {
	for _, mode := range []string{"discovery.uid", "discovery.start", "discovery-migration.pending", "inaccessible", "directory", "custom", "disabled", "selected"} {
		t.Run(mode, func(t *testing.T) {
			h := testhost.Build(t, "https://ingest.example.test")
			switch mode {
			case "disabled":
				h.Config["collect"] = []string{}
			case "selected":
				h.Config["collect"] = []string{"containers"}
			case "custom":
				h.Config["discovery_dir"] = filepath.Join(h.Root, "not-installed")
			case "directory":
				if err := os.MkdirAll(filepath.Join(h.Root, config.DefaultDiscoveryDir), 0750); err != nil {
					t.Fatal(err)
				}
			case "inaccessible":
			default:
				writeFile(t, filepath.Join(h.Root, "/etc/inventory-collector", mode), "BAIT-marker")
			}
			h.WriteConfig(t)
			inv := sshInvocation(h, "print")
			if mode == "inaccessible" {
				inv.env.Files = sshFiles{inv.files, h.Root, config.DefaultDiscoveryDir}
			}
			inv.env.Store = func(string, time.Time) (discover.Store, error) {
				return discover.Store{}, os.ErrPermission
			}
			got := sshInventory(t, h, inv)
			if got["discovery"].Status != "invalid" || got["containers"].Status != "not_collected" || slices.Contains(inv.files.open, h.Config["container_list"].(string)) {
				t.Fatal("bypassed discovery validation")
			}
		})
	}
}

func TestOnlyPrintSkipsMissingDiscovery(t *testing.T) {
	h := testhost.Build(t, "https://ingest.example.test")
	inv := sshInvocation(h, "run")
	s := session{env: inv.env, guard: fsaccess.NewGuard(inv.env.Files)}
	if err := s.load(h.ConfigPath); err != nil || !s.discoverySetUp || s.foundErr == nil || s.cfg.ContainerList != "" || slices.Contains(inv.files.open, h.Config["container_list"].(string)) {
		t.Fatal("manual print exception reached the sender", err)
	}
}

func TestSSHGenerationExcludesLegacyList(t *testing.T) {
	for _, mode := range []string{"complete", "incomplete", "corrupt", "stale"} {
		t.Run(mode, func(t *testing.T) {
			h := buildDiscoveryHost(t)
			path := h.Config["container_list"].(string)
			delete(h.Config, "container_list")
			h.WriteConfig(t)
			if activate(newInvocation(h.Host, nil, "discover").env) != exitOK {
				t.Fatal("discovery")
			}
			zero := 0
			list := detect.Target{ID: "containers", Kind: detect.KindContainerList, Status: "read", Count: &zero,
				Generation: strings.Repeat("c", 32), Slots: &[]detect.ContainerSlot{}, Unassigned: &[]detect.Unassigned{}}
			if mode == "incomplete" {
				list = detect.Target{ID: "containers", Kind: detect.KindContainerList, Status: "not_collected", Reasons: []string{"no_container_list"}}
			}
			addContainerTargets(t, h, []detect.Target{list})
			h.Config["container_list"] = path
			h.WriteConfig(t)
			inv := sshInvocation(h.Host, "print")
			switch mode {
			case "corrupt":
				writeFile(t, filepath.Join(h.dir, "current", "inventory.json"), "{")
			case "stale":
				inv.env.Now = func() time.Time { return fixedNow.Add(16 * time.Minute) }
			}
			got := sshInventory(t, h.Host, inv)
			if slices.Contains(inv.files.open, path) {
				t.Fatal("opened legacy TSV alongside discovery")
			}
			switch mode {
			case "corrupt", "stale":
				want := map[string]string{"corrupt": "invalid", "stale": "stale"}[mode]
				if got["discovery"].Status != want || got["containers"].Status != "not_collected" {
					t.Fatal("lost generation failure", got["discovery"].Status, got["containers"].Status)
				}
			default:
				if !reflect.DeepEqual(got["containers"], list) {
					t.Fatalf("lost verified target: %+v (%s)", got["containers"], got["discovery"].Status)
				}
			}
		})
	}
}
