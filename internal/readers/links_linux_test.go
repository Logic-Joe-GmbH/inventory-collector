package readers

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func TestDerivedLinks(t *testing.T) {
	for _, tc := range []struct {
		name, family, link, suffix, destination, pattern, status string
		outside                                                  int
	}{
		{"typo3", "typo3", "app/typo3conf/ext/my_ext", "/ext_emconf.php", "app/vendor/y/my-ext", "@app/typo3conf/ext/*/ext_emconf.php", "read", 0},
		{"plugin alias", "wordpress", "app/plugins/x", "/plugin.php", "app/config", "@app/plugins/*/*.php", "partial", 1},
		{"shared plugin", "wordpress", "app/plugins/x", "/plugin.php", "app/shared/x", "@app/plugins/*/*.php", "read", 0},
		{"wordpress", "wordpress", "app/plugins/x", "/plugin.php", "shared/x", "@app/plugins/*/plugin.php", "partial", 1},
		{"java", "java", "app/app.jar", "", "app/releases/1/app.jar", "@app/*.jar", "read", 0},
		{"wrong extension", "java", "app/app.jar", "", "app/releases/1/data", "@app/*.jar", "partial", 1},
		{"npm", "tools", "node_modules/cli", "/package.json", "srv/src", "node_modules/*/package.json", "partial", 1},
		{"current", "runtimes", "opt/php/current", "/include/php/main/php_version.h", "opt/php/releases/8.3", "opt/*/*/include/php/main/php_version.h", "partial", 1},
		{"script", "gobin", "local/bin/npm", "", "lib/npm-cli.js", "local/bin/*", "read", 0},
		{"document", "gobin", "local/bin/data", "", "lib/data", "local/bin/*", "read", 0},
		{"forbidden", "gobin", "local/bin/cli", "", ".ssh/key", "local/bin/*", "partial", 1},
		{"escape", "tools", "bin/cli", "", "/../escape", "bin/*", "partial", 0},
		{"missing", "runtimes", "local/man", "/release", "share/man", "local/*/release", "read", 0},
		{"loop", "tools", "bin/loop", "", "bin/loop", "bin/*", "read", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			link, dest := dir+"/"+tc.link, dir+"/"+tc.destination
			if err := os.MkdirAll(path.Dir(link), 0755); err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "escape":
				dest = tc.destination
			case "loop":
			case "missing":
				if err := os.MkdirAll(dest, 0755); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.MkdirAll(path.Dir(dest+tc.suffix), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dest+tc.suffix, []byte("x"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "script" {
				if err := os.Chmod(dest, 0755); err != nil {
					t.Fatal(err)
				}
			}
			target, err := filepath.Rel(path.Dir(link), dest)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "escape" {
				target = dest
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			r := fixture(t, config.Config{})
			r.open = openRoot
			p := host
			p.LocalOverlay = func(m fsaccess.Mount) bool { return m.Point == "/" }
			p.application.Dir = dir + "/app"
			pattern, listing := dir+"/"+tc.pattern, path.Dir(link)
			if strings.HasPrefix(tc.pattern, "@app") {
				pattern = tc.pattern
				listing = "@app" + strings.TrimPrefix(listing, p.application.Dir)
			}
			spec := contract.Spec{Family: tc.family, Files: []string{pattern}, Dirs: []string{listing}}
			opened := false
			var access error
			spec.Read = func(in contract.Input) contract.Result {
				if _, err := in.Files.ReadDir(path.Dir(link)); err != nil {
					panic("listing")
				}
				access = in.Files.WithFile(link+tc.suffix, contract.Limits{Read: 1}, func(f contract.File) error {
					opened = f.Resolved() == dest+tc.suffix
					return nil
				})
				return contract.Result{Status: "read"}
			}
			var got collected
			got.accept(r.runOne(t.Context(), p, spec, r.timeout, nil))
			missing := tc.name == "missing" || tc.name == "loop" || tc.name == "document"
			if got.Status != tc.status || got.LinksOutside != tc.outside || (got.Skipped == 1) != (tc.status == "partial") ||
				opened != (tc.status == "read" && !missing) || errors.Is(access, contract.ErrNotExist) != missing {
				t.Fatalf("status %s skipped %d outside %d opened %t", got.Status, got.Skipped, got.LinksOutside, opened)
			}
		})
	}
}

func TestHiddenLinkTargets(t *testing.T) {
	for _, target := range []string{"/tmp", "/var/tmp", "/run", "/var/run", "/dev/shm"} {
		dir := t.TempDir()
		if err := os.Symlink(target+"/absent-collector-test", dir+"/item"); err != nil {
			t.Fatal(err)
		}
		p := host
		p.LocalOverlay = func(m fsaccess.Mount) bool { return m.Point == "/" }
		r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
			_, _ = in.Files.ReadDir(dir)
			if _, err := in.Files.Stat(dir + "/item"); errors.Is(err, contract.ErrNotExist) {
				panic("silent absence")
			}
			return contract.Result{Status: "read"}
		})
		r.open = openRoot
		r.slots[0].Dirs, r.slots[0].Files = []string{dir}, []string{dir + "/*"}
		got := r.Run(t.Context(), p)[0]
		if got.Status != "partial" || got.Skipped != 1 || got.Reason != "mount_skipped" {
			t.Fatal(got.Status, got.Reason)
		}
	}
}

func TestRuntimePrefixContainsFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/LICENSE", []byte("text"), 0600); err != nil {
		t.Fatal(err)
	}
	p := host
	p.LocalOverlay = func(m fsaccess.Mount) bool { return m.Point == "/" }
	r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
		_, _ = in.Files.ReadDir(dir)
		_, err := in.Files.ReadDir(dir + "/LICENSE/include")
		if !errors.Is(err, contract.ErrNotExist) {
			panic("non-directory")
		}
		_, err = in.Files.Stat(dir + "/LICENSE/include/node/node_version.h")
		if !errors.Is(err, contract.ErrNotExist) {
			panic("file cannot contain header")
		}
		return contract.Result{Status: "read"}
	})
	r.open = openRoot
	r.slots[0].Family = "runtimes"
	r.slots[0].Dirs = []string{dir, dir + "/*/include"}
	r.slots[0].Files = []string{dir + "/*/include/node/node_version.h"}
	if got := r.Run(t.Context(), p)[0]; got.Status != "read" || got.Skipped != 0 {
		t.Fatal(got.Status, got.Skipped)
	}
}

func TestPluginConfigurationNotOffered(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"config.php", "plugin.php"} {
		if err := os.WriteFile(dir+"/"+name, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p := host
	p.LocalOverlay = func(m fsaccess.Mount) bool { return m.Point == "/" }
	r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
		names, err := in.Files.ReadDir(dir)
		if err != nil || len(names) != 1 || names[0] != "plugin.php" {
			panic("configuration offered")
		}
		return contract.Result{Status: "read"}
	})
	r.open = openRoot
	r.slots[0].Dirs = []string{dir}
	if got := r.Run(t.Context(), p)[0]; got.Status != "read" || got.Skipped != 0 || got.LinksOutside != 0 {
		t.Fatal(got.Status, got.Skipped)
	}
}

func TestFixedDanglingLink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("gone", dir+"/current"); err != nil {
		t.Fatal(err)
	}
	p := host
	p.LocalOverlay = func(m fsaccess.Mount) bool { return m.Point == "/" }
	r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
		_, _ = in.Files.Stat(dir + "/current/source")
		return contract.Result{Status: "read"}
	})
	r.open = openRoot
	r.slots[0].Files = []string{dir + "/*/source"}
	if got := r.Run(t.Context(), p)[0]; got.Status != "unreadable" {
		t.Fatal(got.Status)
	}
}

func TestListedLinkFailures(t *testing.T) {
	for _, cause := range []error{fsaccess.ErrMountSkipped, fsaccess.ErrUnreadable, fsaccess.ErrChanged} {
		r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
			_, _ = in.Files.ReadDir("/dir")
			err := in.Files.WithFile("/dir/entry", contract.Limits{}, func(contract.File) error { return nil })
			if errors.Is(err, contract.ErrNotExist) {
				panic("silent failure")
			}
			return contract.Result{Status: "read"}
		})
		r.slots[0].Files = []string{"/dir/*"}
		r.open = func(Place, *view) (root, error) {
			return listedRoot{err: errors.Join(fsaccess.ErrListedLink, cause)}, nil
		}
		got := r.Run(t.Context(), host)[0]
		if cause == fsaccess.ErrChanged {
			if got.Status != "stale" {
				t.Fatal(got.Status)
			}
		} else if got.Status != "partial" || got.Skipped != 1 || got.LinksOutside != 0 ||
			cause == fsaccess.ErrMountSkipped && got.Reason != "mount_skipped" {
			t.Fatal(got.Status, got.Reason)
		}
	}
}
