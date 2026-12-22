package discover

import (
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/mounts"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"strings"
	"testing"
)

func TestBoundCMSRequiresConfirmedRoot(t *testing.T) {
	for _, slot := range []identity.SlotKey{identity.Host, identity.SlotKey(strings.Repeat("e", 64))} {
		host := slot == identity.Host
		r := newRoot(t)
		r.file("/var/www/blog/wp-includes/version.php", "<?php\n$wp_version = '6.6.1';\n")
		r.dir("/var/www/blog/wp-content/plugins")
		r.dir("/var/www/blog/wp-content/themes")
		r.file("/var/www/shop/composer.lock", `{"packages":[{"name":"shopware/core","version":"6.7.16","type":"symfony-bundle"}],"packages-dev":[]}`)
		r.dir("/var/www/shop/custom/plugins")
		result, files := r.find(Options{Slot: slot})
		l, inv, _ := assembleAt(files, &result, &config.Config{}, Stamp{}, host)
		p := readers.Place{Slot: slot}
		for _, app := range result.Applications {
			p.Applications = append(p.Applications, registeredApplication(app, host))
		}
		if len(p.Applications) != 2 {
			t.Fatalf("missing CMS in %s: %v", slot, p.Applications)
		}
		a := bindCMS(readers.Adapters{}, p, &inv)
		var rows []readers.Target
		for i, app := range p.Applications {
			if len(l.Applications[i].CMS) != 1 {
				t.Fatal("missing installation", i)
			}
			system := l.Applications[i].CMS[0]
			read := a.WordPress
			if system == "shopware" {
				read = a.Shopware
			}
			in := contract.Input{Slot: slot, ApplicationKey: app.Key, Application: app.Dir}
			for _, c := range inv.Components[i].Components {
				if strings.Contains(c.BOMRef, "/cms/") {
					t.Fatal("evidence escaped before close")
				}
			}
			got := read(in)
			if !got.PrimaryRead || system == "wordpress" && len(got.Components) != 1 {
				t.Fatal(system, got)
			}
			rows = append(rows, readers.Target{ID: "cms:" + app.Key + ":" + system, Kind: "cms_extensions", Status: got.Status, Components: got.Components, Skipped: got.Skipped})
			in.Application += "/other"
			if read(in).Status != "invalid" {
				t.Fatal("crossed roots")
			}
		}
		if _, err := attachReaders(&l, &inv, rows, nil, p); err != nil {
			t.Fatal(err)
		}
		for i, app := range l.Applications {
			if app.CMS[0] == "wordpress" && len(inv.Components[i].Components) != 1 {
				t.Fatal("missing confirmed core")
			}
		}
	}
}
func TestCMSWithoutLockfile(t *testing.T) {
	r := newRoot(t)
	for _, file := range []string{"a/core/lib/Drupal.php", "b/libraries/src/Version.php", "c/typo3/sysext/core/ext_emconf.php", "d/engine/Shopware/Kernel.php", "e/server/lib-isolated/fs-isolated-server.jar"} {
		r.file("/opt/"+file, "")
	}
	found, _ := r.find(Options{})
	if len(found.Applications) != 5 {
		t.Fatal("missing CMS candidates", found.Applications)
	}
	if disabled, _ := r.find(Options{CMSOff: true}); len(disabled.Applications) != 0 {
		t.Fatal("disabled CMS")
	}
}
func TestAdapterDoesNotUpgradeIncompleteSource(t *testing.T) {
	for _, state := range []string{"partial", "not_collected", "absent", "truncated", "read"} {
		got := primaryAdapter(func(contract.Input) contract.Result { return contract.Result{Status: state} })(contract.Input{})
		if got.PrimaryRead != (state == "read") || got.Status != state {
			t.Fatal(state, got)
		}
	}
}

func TestImageApplicationRoots(t *testing.T) {
	r := newRoot(t)
	for _, dir := range []string{"/app", "/usr/src/app", "/home/node/app"} {
		r.file(dir+"/composer.lock", composerLock)
	}
	slot := identity.SlotKey(strings.Repeat("c", 64))
	found, _ := r.find(Options{Slot: slot})
	if len(found.Applications) != 3 {
		t.Fatal("missing image application", found.Applications)
	}
	for _, a := range found.Applications {
		if a.Label != "app-"+a.Key[:6] || len(registeredApplication(a, false).Covered) != 0 {
			t.Fatal("container used a host label or coverage")
		}
	}
	host, _ := r.find(Options{})
	for _, a := range host.Applications {
		if a.Dir == "/app" || a.Dir == "/usr/src/app" {
			t.Fatal("host scope extended")
		}
	}
}

type databaseOnly struct {
	contract.View
	opened bool
}

func (v *databaseOnly) WithFile(p string, _ contract.Limits, fn func(contract.File) error) error {
	if p == "/var/lib/dpkg/status" {
		v.opened = true
		return fn(installedStatus{})
	}
	return contract.ErrNotExist
}

type installedStatus struct{ contract.File }

func (installedStatus) ReadAll(int64) ([]byte, error) {
	return []byte("Package: demo\nVersion: 1.0\nArchitecture: arm64\nStatus: install ok installed\n\n"), nil
}
func TestPackageDatabaseCannotProveContainerRoot(t *testing.T) {
	v := &databaseOnly{}
	p := (&mounts.Group{}).Place(identity.SlotKey(strings.Repeat("a", 64)), nil, noPackageProof)
	if ok, err := p.Prove(v); ok || err != nil || v.opened {
		t.Fatal("database replaced os-release")
	}
}

func TestDiscoveryFilePolicyAfterReaderIntegration(t *testing.T) {
	const dir = "/var/lib/dpkg/info/"
	if fsaccess.DeniedName(dir+"passwd.list", true) {
		t.Fatal("valid dpkg manifest denied")
	}
	for _, p := range []string{"/etc/passwd", "/srv/passwd.list", dir + "passwd.list.bak", dir + "config.php", dir + "typo3conf/AdditionalConfiguration.php", dir + "config/system/additional.php", dir + "sites/default/settings.local.php", dir + ".env.list"} {
		if !fsaccess.DeniedName(p, true) {
			t.Fatal("exception reached forbidden input", p)
		}
	}
	if !fsaccess.DeniedName(dir+".env.list", false) {
		t.Fatal("always denied name accepted")
	}
}
