package detect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

func TestJSPreviousProjection(t *testing.T) {
	for kind, file := range map[string]string{"npm": "package-lock.json", "pnpm": "pnpm-lock.yaml"} {
		var old lockResult
		if kind == "npm" {
			old = parseNpmLock(lockfile(t, file))
		} else {
			old = parsePnpmLock(lockfile(t, file))
		}
		if old.Status != lockRead || !strings.Contains(strings.Join(summary(old), "\n"), "key=express-lite>ms") {
			t.Fatal("missing historical chain", kind)
		}
	}
}

func TestJSSeparateAliases(t *testing.T) {
	const npm = `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"*","b":"*"}},"node_modules/a":{"name":"demo","version":"1.0.0"},"node_modules/b":{"name":"demo","version":"1.0.0"}}}`
	const pnpm = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a:
        version: demo@1.0.0
      b:
        version: demo@1.0.0
packages:
  demo@1.0.0: {}
snapshots:
  demo@1.0.0: {}
`
	for kind, data := range map[string]string{"npm": npm, "pnpm": pnpm} {
		t.Run(kind, func(t *testing.T) {
			app := config.Application{Service: "demo", Path: t.TempDir(), Kind: []string{kind}}
			file := filepath.Join(app.Path, config.LockfileNames[kind])
			for _, version := range []string{"1.0.0", "1.1.0"} {
				if os.WriteFile(file, []byte(strings.ReplaceAll(data, "1.0.0", version)), 0600) != nil {
					t.Fatal("fixture")
				}
				derive := func(family, place string) (string, error) {
					if family != kind || place != "a" && place != "b" {
						t.Fatal("unexpected installation")
					}
					return strings.Repeat(place, 64), nil
				}
				c, direct, targets, _ := applicationWithOptions(fsaccess.OS{}, app, Options{JSInstance: derive})
				if len(targets) != 1 || targets[0].Status != "read" || len(c.Components) != 2 || len(direct) != 2 || direct[0] == direct[1] {
					t.Fatal("lost distinct aliases", kind, len(c.Components), len(direct))
				}
				for i, child := range c.Components {
					if child.Properties[0].Value != strings.Repeat([]string{"a", "b"}[i], 64) || direct[i] != child.BOMRef {
						t.Fatal("wrong reference or direct edge")
					}
				}
				c, direct, targets, _ = applicationWithOptions(fsaccess.OS{}, app, Options{VerifiedJS: map[string]VerifiedLock{}})
				if targets[0].Status != StatusPartial || targets[0].Skipped != 2 || len(targets[0].Reasons) != 1 ||
					targets[0].Reasons[0] != "identity_unknown" || len(c.Components) != 0 || direct != nil {
					t.Fatal("unverified direct result")
				}
				c, _, targets, _ = applicationWithOptions(fsaccess.OS{}, app, Options{JSInstance: func(string, string) (string, error) {
					return strings.Repeat("c", 64), nil
				}})
				if targets[0].Status != StatusInvalid || len(c.Components) != 0 {
					t.Fatal("key collision reported as complete")
				}
			}
		})
	}
}
