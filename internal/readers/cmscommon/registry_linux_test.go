package cmscommon_test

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

// Exercise actual slot permissions, prefix reads, hard links and denied link
// destinations on the Linux root. Only test setup uses OS file operations.
func TestCMSRegistry(t *testing.T) {
	dir := t.TempDir()
	put := func(file, data string) {
		t.Helper()
		if err := os.MkdirAll(path.Dir(dir+"/"+file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/"+file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("composer.lock", magentoLock)
	put(moduleFile, `{"name":"demo/paper","version":"1.0"}`)
	put(joomlaCore, joomlaRelease)
	put(joomlaPackage, "<extension><version>1.0</version></extension>")
	put("typo3_src-13.4.42/"+typoCore, typoRelease)
	put("vendor/demo/other/ext_emconf.php", typoRelease)
	if err := os.MkdirAll(dir+"/typo3conf/ext", 0755); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"typo3_src":           "typo3_src-13.4.42",
		"typo3":               "typo3_src/typo3",
		"typo3conf/ext/paper": "../../vendor/demo/other",
	} {
		if err := os.Symlink(target, dir+"/"+link); err != nil {
			t.Fatal(err)
		}
	}
	put(drupalCore, drupalRelease)
	put(drupalExt, "version: 1.0")
	put(shopwareCore, shopwareRelease)
	put(pluginXML, "<plugin><version>1.0</version></plugin>")
	put(fsCore, packed(t, "server.class", "data"))
	put(fsFile, packed(t, legacyDescriptor, fsXML))
	put("conf/fs-database.conf", "BAIT")
	put("data/projects/private.fsm", "BAIT")
	for _, file := range []string{
		"typo3conf/ext/masked/ext_emconf.php", "modules/contrib/masked",
		"app/code/Demo/Masked/composer.json", "administrator/components/com_masked",
		"custom/plugins/Masked/plugin.xml",
	} {
		if err := os.MkdirAll(path.Dir(dir+"/"+file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/null", dir+"/"+file); err != nil {
			t.Fatal(err)
		}
	}
	policy, err := identity.New(bytes.Repeat([]byte{7}, 32), identity.Options{NoNames: true})
	if err != nil {
		t.Fatal(err)
	}
	check := func(modified bool) {
		t.Helper()
		reg, err := readers.New(&config.Config{Collect: []string{"cms", "applications"}}, policy, readers.NewBudget())
		if err != nil {
			t.Fatal(err)
		}
		place := readers.Place{
			Slot: identity.Host, Applications: []readers.Application{{Key: "site", Dir: dir, Discovered: true}},
			LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" },
		}
		got := 0
		for _, target := range reg.Run(t.Context(), place) {
			switch target.Family {
			case "typo3", "drupal", "joomla", "magento", "shopware5", "firstspirit":
				got++
			default:
				continue
			}
			if target.ID != "cms:site:"+target.Family || target.Kind != "cms_extensions" {
				t.Fatal("wrong CMS target")
			}
			if modified && target.Family == "drupal" {
				if target.Status != "partial" || target.Skipped == 0 || len(target.Components) != 1 || len(target.Components[0].Components) != 0 {
					t.Fatalf("listed hard link: %s", target.Status)
				}
				continue
			}
			if modified && target.Family == "joomla" {
				if target.Status != "partial" || target.Skipped != 1 || target.LinksOutside != 1 ||
					len(target.Components) != 1 || len(target.Components[0].Components) != 1 {
					t.Fatal("denied link")
				}
				continue
			}
			if target.Status != "read" || len(target.Components) != 1 || len(target.Components[0].Components) != 1 {
				t.Fatalf("%s: %s", target.Family, target.Status)
			}
		}
		if got != 6 {
			t.Fatal("missing targets")
		}
	}
	check(false)
	if err := os.Link(dir+"/"+drupalExt, dir+"/second"); err != nil {
		t.Fatal(err)
	}
	put("settings.php", "BAIT")
	if err := os.Symlink("../../../settings.php", path.Dir(dir+"/"+joomlaPackage)+"/blocked.xml"); err != nil {
		t.Fatal(err)
	}
	check(true)
}
