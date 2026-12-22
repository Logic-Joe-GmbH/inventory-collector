package cmscommon_test

import (
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/joomla"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/magento"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/shopware5"
)

const (
	magentoLock     = `{"packages":[{"name":"magento/product-community-edition","version":"5.2.1","source":{"url":"BAIT"}}]}`
	moduleFile      = "app/code/Demo/Paper/composer.json"
	moduleXML       = "app/code/Demo/Paper/etc/module.xml"
	joomlaCore      = "libraries/src/Version.php"
	joomlaRelease   = "<?php\n// BAIT\npublic const MAJOR_VERSION = 5;\nconst MINOR_VERSION = 2;\nconst PATCH_VERSION = 1;\n"
	joomlaPackage   = "administrator/manifests/packages/pkg_paper.xml"
	shopwareCore    = "engine/Shopware/Kernel.php"
	shopwareRelease = "<?php\n'version' => '5.2.1',\n'version_text' => 'BAIT',\n'revision' => 'BAIT',"
	pluginXML       = "custom/plugins/Paper/plugin.xml"
	legacyJSON      = "engine/Shopware/Plugins/Community/Frontend/Paper/plugin.json"
)

func TestMagentoGolden(t *testing.T) {
	golden(t, magento.Slot(), tree{
		"composer.lock": magentoLock,
		moduleFile:      `{"name":"demo/paper","version":"1.2.3","authors":[{"name":"BAIT"}],"homepage":"BAIT","extra":{"version":"4.3.2"}}`,
		moduleXML:       `<config><module setup_version="4.3.2"/></config>`,
	}, "Demo_Paper", "plugins")
	golden(t, magento.Slot(), tree{
		"composer.lock": magentoLock,
		moduleXML:       `<config xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:noNamespaceSchemaLocation="urn:magento:framework:Module/etc/module.xsd"><module name="BAIT" setup_version="1.2.3"/></config>`,
	}, "Demo_Paper", "plugins")
}

func TestMagentoOwnership(t *testing.T) {
	got := run(t, magento.Slot(), tree{
		"composer.lock": `{"packages":[{"name":"magento/product-enterprise-edition","version":"5.2.1"},{"name":"demo/paper","version":"1.0"}]}`,
		moduleFile:      `{"name":"demo/paper","version":"1.0"}`,
	})
	if got.Status != "read" || len(got.Components) != 1 || len(got.Components[0].Components) != 0 {
		t.Fatal("composer duplicate")
	}
}

func TestJoomlaGolden(t *testing.T) {
	golden(t, joomla.Slot(), tree{
		joomlaCore:    joomlaRelease,
		joomlaPackage: `<extension type="package"><name>BAIT</name><author>BAIT</author><version>1.2.3</version><files><version>4.3.2</version></files></extension>`,
	}, "pkg_paper", "plugins")
	golden(t, joomla.Slot(), tree{
		joomlaCore: joomlaRelease,
		"administrator/components/com_paper/paper.xml": `<extension type="component"><version>1.2.3</version><description>BAIT</description></extension>`,
	}, "com_paper", "plugins")
}

func TestShopwareGolden(t *testing.T) {
	golden(t, shopware5.Slot(), tree{
		shopwareCore: shopwareRelease + "\n" + strings.Repeat("x", 8192),
		pluginXML:    `<plugin><label>BAIT</label><version>1.2.3</version><link>BAIT</link><author>BAIT</author><changelog version="9.9.9"/></plugin>`,
	}, "Paper", "custom-plugins")
	golden(t, shopware5.Slot(), tree{
		"composer.lock": `{"packages":[{"name":"shopware/shopware","version":"5.2.1"}]}`,
		legacyJSON:      `{"currentVersion":"1.2.3","version":"4.3.2","link":"BAIT","author":"BAIT","label":{"de":"BAIT"}}`,
	}, "Paper", "custom-plugins")
}

func TestIncompleteCore(t *testing.T) {
	for _, body := range []string{"", "const MAJOR_VERSION = 5;\nconst MINOR_VERSION = 2;", joomlaRelease[:len(joomlaRelease)-2], strings.Repeat("\n", 8192) + joomlaRelease, strings.Replace(joomlaRelease, " = 1;", " = 1+2;", 1)} {
		gap(t, joomla.Slot(), tree{joomlaCore: body})
	}
	for _, body := range []string{"", "'version' => '1.", "'version' => '___VERSION___',", "'version' => '1.2' . '3',", strings.Repeat("\n", 8192) + shopwareRelease} {
		gap(t, shopware5.Slot(), tree{shopwareCore: body})
	}
	for _, body := range []string{"", "{", `{"packages":[{"name":"magento/product-community-edition","version":"unknown"}]}`, strings.Repeat(" ", 256<<10) + magentoLock} {
		gap(t, magento.Slot(), tree{"composer.lock": body})
	}
}

func TestXMLLimits(t *testing.T) {
	for _, body := range []string{"", "<extension><version>1.2.3</version>", "<extension><version>unknown</version></extension>",
		"<extension><version>1.2.3</version><version>3.2.1</version></extension>",
		"<extension><nested><version>1.2.3</version></nested></extension>",
		`<!DOCTYPE extension SYSTEM "BAIT"><extension><version>1.2.3</version></extension>`,
		`<?xml-stylesheet href="BAIT"?><extension><version>1.2.3</version></extension>`,
		`<extension><version>1.2.&#51;</version></extension>`,
		`<extension><version>1.2.3</version><include href="BAIT"/></extension>`,
		"<extension>" + strings.Repeat("<item>", 33) + strings.Repeat("</item>", 33) + "<version>1.2.3</version></extension>",
		strings.Repeat(" ", 256<<10) + "<extension><version>1.2.3</version></extension>"} {
		gap(t, joomla.Slot(), tree{joomlaCore: joomlaRelease, joomlaPackage: body})
		gap(t, shopware5.Slot(), tree{shopwareCore: shopwareRelease, pluginXML: strings.ReplaceAll(body, "extension", "plugin")})
	}
	for _, body := range []string{"", "<config>", `<config><module setup_version="unknown"/></config>`, `<config><module setup_version="1.2.3" setup_version="4.5.6"/></config>`, strings.Repeat(" ", 256<<10) + "<config/>"} {
		gap(t, magento.Slot(), tree{"composer.lock": magentoLock, moduleXML: body})
	}
}

func TestJSONLimits(t *testing.T) {
	for _, body := range []string{"", "{", `{"name":"demo/paper","version":"unknown","currentVersion":"unknown"}`,
		`{"name":"demo/paper","version":"1.2.3","version":"2.3.4","currentVersion":"1.2.3","current\u0056ersion":"2.3.4"}`,
		`{"name":"demo/paper","details":{"version":"1.2.3","currentVersion":"1.2.3"}}`, strings.Repeat(" ", 256<<10) + "{}"} {
		gap(t, magento.Slot(), tree{"composer.lock": magentoLock, moduleFile: body})
		gap(t, shopware5.Slot(), tree{shopwareCore: shopwareRelease, legacyJSON: body})
	}
}
