package cmscommon_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/drupal"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/firstspirit"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/joomla"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/magento"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/shopware5"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/typo3"
)

// Shared, synthetic examples. The platform wraps these exact entries in
// inventory envelopes before applying them to its real test database.
func TestPlatformReaderOutput(t *testing.T) {
	data, err := os.ReadFile("testdata/cms-060.json")
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string][]bom.Component
	if err := json.Unmarshal(data, &expected); err != nil {
		t.Fatal(err)
	}
	check := func(cms string, got []bom.Component) {
		t.Helper()
		actual, _ := json.Marshal(got)
		want, _ := json.Marshal(expected[cms])
		if string(actual) != string(want) {
			t.Fatalf("%s reader output differs: %s", cms, actual)
		}
	}
	const typo = "'version' => '1.2.3',"
	const manifest = "<extension><version>1.2.3</version></extension>"
	const plugin = "<plugin><version>1.2.3</version></plugin>"
	for _, tc := range []struct {
		spec contract.Spec
		data tree
	}{
		{typo3.Slot(), tree{typoCore: typoRelease, typoExt: typo, "typo3conf/ext/sky/ext_emconf.php": typo}},
		{drupal.Slot(), tree{drupalCore: drupalRelease, drupalExt: "version: '8.x-1.23'", "themes/contrib/sky/sky.info.yml": "version: 1.2.3"}},
		{magento.Slot(), tree{
			"composer.lock":                   strings.Replace(magentoLock, "5.2.1", "2.4.7-p3", 1),
			moduleFile:                        `{"name":"demo/paper","version":"1.2.3"}`,
			"app/code/Demo/Sky/composer.json": `{"name":"demo/sky","version":"1.2.3"}`,
		}},
		{joomla.Slot(), tree{joomlaCore: joomlaRelease, joomlaPackage: manifest, "administrator/manifests/packages/pkg_sky.xml": manifest}},
		{shopware5.Slot(), tree{shopwareCore: shopwareRelease, pluginXML: plugin, "custom/plugins/Sky/plugin.xml": plugin}},
		{firstspirit.Slot(), tree{
			fsCore:                   packed(t, "server.class", "data"),
			fsFile:                   packed(t, legacyDescriptor, fsXML),
			"data/modules/other.fsm": packed(t, legacyDescriptor, strings.Replace(fsXML, "Formcentric", "BasicWorkflows", 1)),
		}},
	} {
		got := run(t, tc.spec, tc.data)
		if got.Status != "read" {
			t.Fatal(tc.spec.Family, got.Status)
		}
		check(tc.spec.Family, got.Components)
	}

	root := t.TempDir()
	const lock = `{"packages":[{"name":"ibexa/core","version":"4.6.1","type":"library"},{"name":"ibexa/content","version":"4.6.1","type":"metapackage"},{"name":"demo/paper","version":"1.2.3","type":"ibexa-bundle"},{"name":"demo/sky","version":"1.2.3","type":"ezplatform-bundle"}]}`
	if err := os.WriteFile(root+"/composer.lock", []byte(lock), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Collect: []string{"applications"}, Applications: []config.Application{
		{Service: "site", Environment: "production", Kind: []string{"composer"}, Path: root, System: "demo"},
	}}
	baits := []string{".env", ".env.local", "config/packages/private.yml", "config/secrets/one", "var/private"}
	for _, bait := range baits {
		file := filepath.Join(root, bait)
		if os.MkdirAll(filepath.Dir(file), 0700) != nil || os.WriteFile(file, []byte("BAIT"), 0600) != nil {
			t.Fatal("fixture")
		}
	}
	guard := fsaccess.NewGuard(fsaccess.OS{})
	options := detect.Options{SystemRoot: root, AdminUID: uint32(os.Getuid())}
	detect.AllowPaths(guard, cfg, options)
	doc, _ := detect.Collect(t.Context(), cfg, guard, options)
	for _, opened := range guard.Opened() {
		for _, bait := range baits {
			if opened == filepath.Join(root, bait) {
				t.Fatal("opened Ibexa bait")
			}
		}
	}
	for _, app := range doc.Components {
		if app.BOMRef == "app:site" {
			check("ibexa", app.Components)
			return
		}
	}
	t.Fatal("composer application missing")
}
