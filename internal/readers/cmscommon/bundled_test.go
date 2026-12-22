package cmscommon_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/drupal"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/joomla"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/magento"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/typo3"
)

func TestJoomlaBundledComponents(t *testing.T) {
	const base = "administrator/components/"
	const author = "<author>Joomla! Project</author>"
	const manifest = "<extension>" + author + "<version>3.0.0</version></extension>"
	data := tree{joomlaCore: joomlaRelease, base + "index.html": ""}
	data["administrator/manifests/packages/pkg_en-GB.xml"] = strings.Replace(manifest, "3.0.0", "5.2.1.1", 1)
	for _, name := range strings.Fields("actionlogs admin ajax associations banners cache categories checkin config contact content contenthistory cpanel fields finder guidedtours installer joomlaupdate languages login mails media menus messages modules newsfeeds plugins postinstall privacy redirect scheduler tags templates users workflow wrapper") {
		dir := base + "com_" + name + "/"
		data[dir+"access.xml"] = "<access/>"
		data[dir+"config.xml"] = "<config/>"
		data[dir+name+".xml"] = manifest
	}
	data[base+"com_admin/admin.xml"] = "<extension>" + author + "</extension>"
	got := run(t, joomla.Slot(), data)
	if got.Status != "read" || got.Skipped != 0 || len(got.Components) != 1 ||
		got.Components[0].Version != "5.2.1" || len(got.Components[0].Components) != 0 {
		t.Fatal("bundled components", got.Status, got.Skipped)
	}
	legacy := tree{
		joomlaCore:                     strings.Replace(joomlaRelease, "= 5;", "= 3;", 1),
		base + "com_search/search.xml": manifest,
	}
	if got := run(t, joomla.Slot(), legacy); got.Status != "read" || len(got.Components) != 1 || len(got.Components[0].Components) != 0 {
		t.Fatal("bundled search in Joomla 3")
	}
	data[base+"com_content/content.xml"] = strings.Replace(manifest, "Joomla! Project", "BAIT", 1)
	data[base+"com_paper/paper.xml"] = manifest
	data[base+"com_paper/access.xml"] = "<access/>"
	data[base+"com_paper/config.xml"] = "<config/>"
	got = run(t, joomla.Slot(), data)
	if got.Status != "read" || len(got.Components) != 1 || len(got.Components[0].Components) != 2 ||
		got.Components[0].Components[0].Name != "com_content" || got.Components[0].Components[1].Name != "com_paper" {
		t.Fatal("author or name alone hid a component", got.Status)
	}
}

func TestCMSCoreDirectories(t *testing.T) {
	golden(t, typo3.Slot(), tree{
		typoCore: typoRelease, typoExt: "'version' => '1.2.3',",
		"typo3/sysext/backend/ext_emconf.php": "BAIT",
	}, "paper", "plugins")
	golden(t, drupal.Slot(), tree{
		drupalCore: drupalRelease, drupalExt: "version: 1.2.3",
		"core/modules/user/user.info.yml": "BAIT",
	}, "paper", "plugins")
	golden(t, magento.Slot(), tree{
		"composer.lock":                           magentoLock,
		"app/code/Magento/Catalog/composer.json":  `{"name":"magento/module-catalog","version":"104.0.7"}`,
		"app/code/Magento/Catalog/etc/module.xml": "BAIT",
		"app/code/Magento/Paper/composer.json":    `{"name":"demo/paper","version":"1.2.3"}`,
	}, "Magento_Paper", "plugins")
}

func TestJoomlaCombinedManifestLimit(t *testing.T) {
	data := tree{joomlaCore: joomlaRelease}
	for i := 0; i < 1000; i++ {
		data["administrator/manifests/packages/pkg_"+strconv.Itoa(i)+".xml"] = "<extension><version>1.0</version></extension>"
	}
	data["administrator/components/com_paper/paper.xml"] = "<extension><version>1.0</version></extension>"
	got := run(t, joomla.Slot(), data)
	if got.Status != "truncated" || got.Skipped != 1 || len(got.Components) != 1 || len(got.Components[0].Components) != 1000 {
		t.Fatal("total manifest limit", got.Status, got.Skipped)
	}
}

func TestMagentoConflictingProducts(t *testing.T) {
	data := tree{
		"composer.lock": `{"packages":[{"name":"magento/product-community-edition","version":"2.4.7-p3"},{"name":"magento/product-enterprise-edition","version":"2.4.7-p2"}]}`,
		moduleFile:      `{"name":"demo/paper","version":"1.0"}`,
	}
	got := run(t, magento.Slot(), data)
	if got.Status != "partial" || len(got.Components) != 1 || got.Components[0].Version != "" {
		t.Fatal("conflicting products must not select one version")
	}
}
