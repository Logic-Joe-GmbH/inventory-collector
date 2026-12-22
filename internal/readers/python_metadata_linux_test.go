package readers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"slices"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

// Run the actual slots, lease and checked root. The second run differs
// only by the additional name of one file outside the installation.
func TestPythonMetadataRegistry(t *testing.T) {
	for _, family := range []string{"pypi", "tools"} {
		for _, hidden := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/no_names=%t", family, hidden), func(t *testing.T) {
				dir := t.TempDir()
				write := func(file, data string) {
					t.Helper()
					if err := os.MkdirAll(path.Dir(file), 0755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(file, []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
				}
				cfg := config.Config{NoNames: hidden}
				place := Place{Slot: identity.Host, LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" }}
				const site = "/lib/python3.13/site-packages/"
				env := dir + "/project/.venv"
				peer := env
				other := "pkg:pypi/requests@2.32.3"
				otherFile := dir + "/project/uv.lock"
				if family == "pypi" {
					cfg.Collect = []string{"applications"}
					place.Applications = []Application{{Key: "demo", Dir: dir + "/project"}}
					write(otherFile, "version = 1\nrevision = 3\n[[package]]\nname = 'requests'\nversion = '2.32.3'\nsource = {registry = 'https://pypi.org/simple'}\n")
				} else {
					cfg.Collect = []string{"tools"}
					home := dir + "/home"
					place.Homes = []string{home}
					root := home + "/.local/share/pipx/venvs"
					env, peer = root+"/demo", root+"/peer"
					write(root+"/CACHEDIR.TAG", "qzmark")
					otherFile = home + "/.npm-global/lib/node_modules/semver/package.json"
					write(otherFile, `{"name":"semver","version":"7.6.1"}`)
					other = "pkg:npm/semver@7.6.1"
				}
				metadata := env + site + "qzmark-7.5.1.dist-info/METADATA"
				neighbor := peer + site + "httpie-3.2.4.dist-info/METADATA"
				write(metadata, "Metadata-Version: 2.4\nName: pytest\nVersion: 8.3.4\n\nqzmark\n")
				write(neighbor, "Metadata-Version: 2.4\nName: httpie\nVersion: 3.2.4\n\n")
				names, err := cfg.Names(bytes.Repeat([]byte{7}, 32), place.Homes)
				if err != nil {
					t.Fatal(err)
				}
				run := func() Target {
					t.Helper()
					r, err := New(&cfg, names, NewBudget())
					if err != nil {
						t.Fatal(err)
					}
					for _, got := range r.Run(t.Context(), place) {
						if got.Family == family {
							t.Logf("%s status=%s skipped=%d components=%d access=%q", got.ID, got.Status, got.Skipped, len(got.Components), got.AccessReason)
							return got
						}
					}
					t.Fatal("missing target")
					return Target{}
				}
				check := func(got Target, status string, skipped int, want ...string) {
					t.Helper()
					if got.Status != status || got.Skipped != skipped || got.AccessReason != "" {
						t.Errorf("want %s with %d skipped", status, skipped)
					}
					var urls []string
					for _, c := range got.Components {
						urls = append(urls, c.Purl)
					}
					slices.Sort(urls)
					slices.Sort(want)
					if !slices.Equal(urls, want) {
						t.Error("lost independent evidence or retained blocked package")
					}
					data, err := json.Marshal(got)
					if err != nil || bytes.Contains(data, []byte("qzmark")) || bytes.Contains(data, []byte("7.5.1")) ||
						skipped != 0 && (bytes.Contains(data, []byte("pytest")) || bytes.Contains(data, []byte("8.3.4"))) {
						t.Error("disclosed a path or blocked metadata")
					}
				}
				check(run(), "read", 0, other, "pkg:pypi/httpie@3.2.4", "pkg:pypi/pytest@8.3.4")
				if err := os.Link(metadata, dir+"/cache"); err != nil {
					t.Fatal(err)
				}
				check(run(), "partial", 1, other, "pkg:pypi/httpie@3.2.4")
				if err := os.Link(neighbor, dir+"/cache-peer"); err != nil {
					t.Fatal(err)
				}
				check(run(), "partial", 2, other)

				// A directory in place of METADATA is a different error.
				malformed := env + site + "invalid.dist-info"
				if err := os.MkdirAll(malformed+"/METADATA", 0755); err != nil {
					t.Fatal(err)
				}
				check(run(), "unreadable", 0)
				if err := os.Rename(malformed, dir+"/invalid"); err != nil {
					t.Fatal(err)
				}

				// Neither the fixed lock nor npm's package.json is METADATA.
				if err := os.Link(otherFile, dir+"/cache-other"); err != nil {
					t.Fatal(err)
				}
				check(run(), "unreadable", 0)
			})
		}
	}
}
