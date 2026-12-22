package cmscommon_test

import (
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/joomla"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/magento"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/shopware5"
)

func TestJoomlaEscapedMetadata(t *testing.T) {
	const components = "administrator/components/"
	const manifest = `<extension type="component"><author>Joomla! Project</author>
<copyright>BAIT &amp; text</copyright><description>BAIT &lt; &#38; &gt;</description>
<administration><submenu><menu link="option=com_demo&amp;view=BAIT">BAIT</menu></submenu></administration>
<version>1.2.3</version></extension>`
	data := tree{joomlaCore: joomlaRelease}
	for _, name := range []string{"banners", "contact", "newsfeeds", "postinstall"} {
		data[components+"com_"+name+"/"+name+".xml"] = manifest
	}
	data[components+"com_paper/paper.xml"] = strings.Replace(manifest, "Joomla! Project", "BAIT", 1)
	golden(t, joomla.Slot(), data, "com_paper", "plugins")

	// Neither half of the ownership proof suffices by itself.
	golden(t, joomla.Slot(), tree{joomlaCore: joomlaRelease, joomlaPackage: manifest}, "pkg_paper", "plugins")
	golden(t, joomla.Slot(), tree{
		joomlaCore:                             joomlaRelease,
		components + "com_contact/contact.xml": strings.Replace(manifest, "Joomla! Project", "BAIT", 1),
	}, "com_contact", "plugins")
}

func TestJoomlaProtectedFields(t *testing.T) {
	const head = "<extension>"
	const author = "<author>Joomla! Project</author>"
	const version = "<version>1.2.3</version>"
	const end = "</extension>"
	for _, body := range []string{
		head + "<author>Joomla&#33; Project</author>" + version + end,
		head + author + "<version>1.2.&#51;</version>" + end,
		head + author + version + author + end,
		head + author + version + version + end,
		head + "<author><item>Joomla! Project</item></author>" + version + end,
		head + author + "<version>1.2<!--BAIT-->.3</version>" + end,
		head + author + version + "<description>&unknown;</description>" + end,
		head + author + version + `<description xmlns="urn:foreign">BAIT</description>` + end,
		`<extension xmlns:x="urn:foreign">` + author + version + "<x:version/>" + end,
		`<!DOCTYPE extension [<!ENTITY x SYSTEM "BAIT">]>` + head + author + version + "<description>&x;</description>" + end,
	} {
		for _, file := range []string{"administrator/components/com_banners/banners.xml", joomlaPackage} {
			got := run(t, joomla.Slot(), tree{joomlaCore: joomlaRelease, file: body})
			if got.Status != "partial" || len(got.Components) != 1 || len(got.Components[0].Components) != 1 ||
				got.Components[0].Components[0].Version != "" {
				t.Fatal("ambiguous evidence accepted", got.Status)
			}
		}
	}
}

func TestEscapesRemainCMSLocal(t *testing.T) {
	gap(t, shopware5.Slot(), tree{shopwareCore: shopwareRelease, pluginXML: "<plugin><label>BAIT &amp; text</label><version>1.2.3</version></plugin>"})
	gap(t, magento.Slot(), tree{"composer.lock": magentoLock, moduleXML: `<config><module name="BAIT &amp; text" setup_version="1.2.3"/></config>`})
}
