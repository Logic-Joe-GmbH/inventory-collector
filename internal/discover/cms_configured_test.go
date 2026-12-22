package discover

import (
	"os"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

type blockedSite struct{ fsaccess.OS }

func (b blockedSite) OpenDirNoFollow(root, rel string) (fsaccess.Dir, error) {
	if rel == "/srv/site" {
		return nil, os.ErrPermission
	}
	return b.OS.OpenDirNoFollow(root, rel)
}

func TestCMSConfiguredBoundaries(t *testing.T) {
	r := newRoot(t)
	r.file("/srv/site/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
	r.dir("/srv/site/wp-content/plugins")
	r.dir("/srv/site/wp-content/themes")
	r.file("/srv/site/sub/composer.lock", composerLock)
	r.file("/srv/site/composer.lock", composerLock)
	r.file("/outside/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
	site := r.at("/srv/site")
	options := Options{Configured: []string{site, r.at("/outside")}}
	found, files := r.find(options)
	if len(found.Applications) != 1 || found.Applications[0].cmsSite != 1 || len(found.Applications[0].Kind) != 0 ||
		len(found.Applications[0].CMS) != 1 || found.CopyFailed != 0 {
		t.Fatal("configured CMS missing or expanded search")
	}
	for _, p := range files.Opened() {
		if strings.HasSuffix(p, "/composer.lock") || strings.HasPrefix(p, r.at("/outside/")+"/") {
			t.Fatal("read outside scope")
		}
	}
	for _, opts := range []Options{
		{Configured: options.Configured, Legacy: true},
		{Configured: options.Configured, CMSOff: true},
		{Configured: options.Configured, Exclude: []string{"/srv/site"}},
	} {
		if got, _ := r.find(opts); len(got.Applications) != 0 {
			t.Fatal("veto ignored")
		}
	}

	denied := fsaccess.NewDiscovery(blockedSite{})
	Allow(denied, r.root)
	options.SystemRoot, options.Names = r.root, testPolicy()
	options.Salt = []byte(strings.Repeat("s", 32))
	if got := Find(denied, options); got.CopyFailed == 0 || len(got.Applications) != 0 {
		t.Fatal("unreadable site was treated as absent")
	}

	r.link("site", "/srv/alias")
	options.Configured = append(options.Configured, r.at("/srv/alias"))
	if got, _ := r.find(options); got.CopyFailed == 0 || len(got.Applications) != 0 {
		t.Fatal("ambiguous service binding")
	}
}
