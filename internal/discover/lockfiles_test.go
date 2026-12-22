package discover

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

func TestMixedLockfileGeneration(t *testing.T) {
	if !slices.Equal(fsaccess.LockfileNames, []string{"composer.lock", "package-lock.json", "pnpm-lock.yaml"}) {
		t.Error("legacy finder must only see kinds supported by its generation format")
	}
	r := newRoot(t)
	r.file("/var/www/shop/composer.lock", composerLock)
	r.file("/var/www/html/package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"x"}}}`)
	r.file("/srv/project/pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
	for _, dir := range []string{"/var/www/shop", "/var/www/html", "/srv/project", "/srv/only-new"} {
		for _, name := range []string{"yarn.lock", "requirements.txt", "poetry.lock", "uv.lock"} {
			r.file(dir+"/"+name, "unhandled")
		}
	}
	found, files := r.find(Options{})
	dir := filepath.Join(t.TempDir(), "discovery")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	written, err := Write(files, dir, found, uid)
	if err != nil || written.CopyFailed != 0 {
		t.Fatalf("write: %v, failures: %d", err, written.CopyFailed)
	}
	list, gen := Current(dir)
	loaded, err := Load(fsaccess.OS{}, list, gen, uid)
	if err != nil || len(loaded.Applications) != 4 {
		t.Fatalf("load: %v, applications: %d", err, len(loaded.Applications))
	}
}

func TestInstalledManifestLocations(t *testing.T) {
	r := newRoot(t)
	for _, p := range []string{"npm/node_modules/.package-lock.json", "php/vendor/composer/installed.json", "env/.venv/lib/python3.12/site-packages/pkg.dist-info/METADATA", "py/requirements-dev.txt", "unused/node_modules/pkg/package-lock.json"} {
		r.file("/srv/"+p, "unread")
	}
	result, _ := r.find(Options{CMSOff: true})
	if len(result.Applications) != 4 {
		t.Fatal(labels(result))
	}
	for _, a := range result.Applications {
		if len(a.Kind) != 1 || a.Kind[0] != map[string]string{"npm": "npm", "php": "composer", "env": "pypi", "py": "requirements"}[a.Label] {
			t.Fatal(a.Label, a.Kind)
		}
	}
}
