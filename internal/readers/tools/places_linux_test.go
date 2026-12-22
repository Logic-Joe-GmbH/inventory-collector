package tools_test

import (
	"bytes"
	"os"
	"path"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
)

// Use the actual registry, policy and verified root, including ordinary
// files next to pipx environments and an unrelated lib64 alias.
func TestPipxThroughRegistry(t *testing.T) {
	home := t.TempDir()
	root := home + "/.local/share/pipx/venvs"
	base := root + "/demo"
	metadata := base + "/lib/python3.13/site-packages/httpie-3.2.4.dist-info/METADATA"
	for file, data := range map[string]string{
		metadata:               "Metadata-Version: 2.4\nName: HTTPie\nVersion: 3.2.4\n\n",
		root + "/CACHEDIR.TAG": "ignored",
		home + "/.npm-global/lib/node_modules/other/package.json": `{"name":"other","version":"2.0.0"}`,
	} {
		if os.MkdirAll(path.Dir(file), 0755) != nil || os.WriteFile(file, []byte(data), 0600) != nil {
			t.Fatal("fixture")
		}
	}
	if os.Symlink("lib", base+"/lib64") != nil {
		t.Fatal("fixture link")
	}
	run := func() readers.Target {
		cfg := config.Config{Collect: []string{"tools"}}
		homes := []string{home}
		names, err := cfg.Names(bytes.Repeat([]byte{7}, 32), homes)
		if err != nil {
			t.Fatal("policy")
		}
		registry, err := readers.New(&cfg, names, readers.NewBudget())
		if err != nil {
			t.Fatal("registry")
		}
		for _, answer := range registry.Run(t.Context(), readers.Place{
			Slot: identity.Host, Homes: homes, LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" },
		}) {
			if answer.Family == "tools" {
				return answer
			}
		}
		t.Fatal("no tools target")
		return readers.Target{}
	}
	r := run()
	found := false
	for _, c := range r.Components {
		if c.Purl == "pkg:pypi/httpie@3.2.4" && c.Properties[1].Value == "person" {
			found = true
		}
	}
	if r.Status != "read" || !found || len(r.Components) < 2 {
		t.Fatal("pipx affected inventory", r.Status, len(r.Components), r.Skipped)
	}
	if os.Remove(metadata) != nil {
		t.Fatal("fixture removal")
	}
	after := run()
	if after.Status != "partial" || after.Skipped != 1 || len(after.Components) != len(r.Components)-1 {
		t.Fatal("lost unrelated tool after missing metadata", after.Status, after.Skipped)
	}
	if after.ToolResults["pipx"].Status != "partial" || after.ToolResults["pipx"].Skipped != 1 ||
		after.ToolResults["npm"].Status != "read" || after.ToolResults["npm"].Skipped != 0 {
		t.Fatal("registry lost the affected tool target")
	}
}
