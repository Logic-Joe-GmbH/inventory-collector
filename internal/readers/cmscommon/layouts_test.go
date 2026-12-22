package cmscommon_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/drupal"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/joomla"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/magento"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/shopware5"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/typo3"
)

func TestWebRootsAndOptionalLocations(t *testing.T) {
	golden(t, drupal.Slot(), tree{"web/" + drupalCore: drupalRelease, "web/" + drupalExt: "version: 1.2.3"}, "paper", "plugins")
	golden(t, typo3.Slot(), tree{
		"composer.lock":     `{"packages":[{"name":"typo3/cms-core","version":"5.2.1"}]}`,
		"public/" + typoExt: "'version' => '1.2.3',",
	}, "paper", "plugins")
	for _, tc := range []struct {
		spec contract.Spec
		data tree
	}{
		{drupal.Slot(), tree{"web/" + drupalCore: drupalRelease}},
		{typo3.Slot(), tree{typoCore: typoRelease}},
		{magento.Slot(), tree{"composer.lock": magentoLock}},
	} {
		got := run(t, tc.spec, tc.data)
		if got.Status != "read" || len(got.Components) != 1 || got.Components[0].Version != "5.2.1" {
			t.Fatal("optional location", tc.spec.Family, got.Status)
		}
	}
	if got := run(t, shopware5.Slot(), tree{pluginXML: "<plugin><version>1.0</version></plugin>"}); got.Status != "absent" || len(got.Components) != 0 {
		t.Fatal("custom/plugins alone cannot establish Shopware 5")
	}
}

func TestJoomlaExtraVersion(t *testing.T) {
	for literal, want := range map[string]string{"''": "5.2.1", "'beta3'": "5.2.1-beta3", "'RC1'": "5.2.1-rc1", "'rc'.'1'": "", "'BAIT'": ""} {
		data := tree{joomlaCore: joomlaRelease + "public const EXTRA_VERSION = " + literal + ";"}
		got := run(t, joomla.Slot(), data)
		if len(got.Components) != 1 || got.Components[0].Version != want || (got.Status == "partial") != (want == "") {
			t.Fatal("Joomla pre-release", literal)
		}
	}
}

func TestLargeComposerLock(t *testing.T) {
	var lock strings.Builder
	lock.WriteString(`{"packages":[`)
	for i := 0; i < 5000; i++ {
		lock.WriteString(`{"name":"demo/item` + strconv.Itoa(i) + `","version":"1.0","description":"BAIT"},`)
	}
	lock.WriteString(`{"name":"drupal/core","version":"5.2.1"}],"packages-dev":[]}`)
	body := lock.String()
	for _, spec := range []contract.Spec{drupal.Slot(), typo3.Slot(), magento.Slot(), shopware5.Slot()} {
		got := run(t, spec, tree{"composer.lock": body})
		if spec.Family == "drupal" {
			if got.Status != "read" || len(got.Components) != 1 || got.Components[0].Version != "5.2.1" {
				t.Fatal("late package missing")
			}
		} else if got.Status != "absent" {
			t.Fatal("unrelated lock", spec.Family, got.Status)
		}
	}
	for _, invalid := range []string{
		body[:len(body)-1], strings.Replace(body, "item4999", "item0", 1),
		`{"packages":[],"packages-dev":{}}`, `{"packages":[{"name":"a/b","version":"1.2","na\u006de":"a/c"}]}`,
	} {
		gap(t, drupal.Slot(), tree{"composer.lock": invalid})
	}
	for _, invalid := range []string{
		strings.Repeat(" ", 8<<20) + body,
		strings.Repeat(" ", 256<<10) + magentoLock,
		`{"packages":[{"name":"a/b","version":"1.0","extra":"` + strings.Repeat("x", 256<<10) + `"}]}`,
		`{"packages":[],"extra":` + strings.Repeat("[", 33) + strings.Repeat("]", 33) + "}",
		`{"packages":[{"name":"a/b","version":"1.2","extra":[` + strings.Repeat("0,", 12000) + "0]}]}",
	} {
		got := run(t, drupal.Slot(), tree{"composer.lock": invalid})
		if got.Status != "truncated" || got.Skipped == 0 || len(got.Components) != 0 {
			t.Fatal("unsafe lock budget")
		}
	}
}
