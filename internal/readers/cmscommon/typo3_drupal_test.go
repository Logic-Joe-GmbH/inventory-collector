package cmscommon_test

import (
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/drupal"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/typo3"
)

const (
	typoCore      = "typo3/sysext/core/ext_emconf.php"
	typoExt       = "typo3conf/ext/paper/ext_emconf.php"
	typoRelease   = "<?php\n'author' => 'BAIT',\n'version' => '5.2.1',\n"
	drupalCore    = "core/lib/Drupal.php"
	drupalExt     = "modules/contrib/paper/paper.info.yml"
	drupalRelease = "<?php\n/* BAIT */\npublic const VERSION = '5.2.1';\n"
)

func TestTYPO3Golden(t *testing.T) {
	golden(t, typo3.Slot(), tree{
		typoCore: typoRelease,
		typoExt:  "'author_email' => 'BAIT',\n'version' => '1.2.3',\n'description' => 'BAIT',",
	}, "paper", "plugins")
}

func TestTYPO3ExtensionWithoutCore(t *testing.T) {
	got := run(t, typo3.Slot(), tree{typoExt: typoRelease})
	if got.Status != "partial" || got.Reason != "" || len(got.Components) != 1 ||
		got.Components[0].Name != "paper" || got.Components[0].Version != "5.2.1" {
		t.Fatal("extension alone cannot establish a complete installation", got.Status)
	}
}

func TestDrupalGolden(t *testing.T) {
	golden(t, drupal.Slot(), tree{
		drupalCore: drupalRelease + strings.Repeat("x", 9000),
		drupalExt:  "name: BAIT\nauthor: BAIT\nversion: '1.2.3'\nurl: BAIT\n",
	}, "paper", "plugins")
	golden(t, drupal.Slot(), tree{
		drupalCore:                        drupalRelease,
		"themes/contrib/sky/sky.info.yml": "version: 1.2.3 # BAIT\n",
	}, "sky", "themes")
}

func TestPHPLimits(t *testing.T) {
	for _, body := range []string{"", "'version' => '1.2", "'version' => 'unknown',", "'version' => '1.2' . '3',",
		"/*\n'version' => '1.2.3',\n*/", "'version' => '1.2.3',\n'version' => '4.5.6',",
		strings.Repeat(" ", 8192-len("'version' => '1.2.3',")) + "'version' => '1.2.3', . BAIT",
	} {
		gap(t, typo3.Slot(), tree{typoCore: typoRelease, typoExt: body})
		gap(t, typo3.Slot(), tree{typoCore: body})
	}
	for _, body := range []string{"", "const VERSION = '4.1", "const VERSION = 'unknown';", "const VERSION = '3.2'.'1';", strings.Repeat(" ", 8193) + drupalRelease} {
		gap(t, drupal.Slot(), tree{drupalCore: body})
	}
}

func TestDrupalProjectVersions(t *testing.T) {
	for _, version := range []string{"8.x-1.23", "8.x-2.0-rc1", "8.x-1.0-beta5", "8.x-2.0-alpha3"} {
		got := run(t, drupal.Slot(), tree{drupalCore: drupalRelease, drupalExt: "version: '" + version + "'"})
		if got.Status != "read" || got.Components[0].Components[0].Version != version {
			t.Fatal("Drupal project release not preserved")
		}
		gap(t, typo3.Slot(), tree{typoCore: typoRelease, typoExt: "'version' => '" + version + "',"})
	}
	for _, version := range []string{"8.x-1", "8.x-1.2-rc", "8.x-2.0-BAIT", "8.x-1.23.4"} {
		gap(t, drupal.Slot(), tree{drupalCore: drupalRelease, drupalExt: "version: " + version})
	}
}

func TestDrupalInfoLimits(t *testing.T) {
	for _, body := range []string{"", "version: '1.2", "version: unknown", "version: 1.2.", "version: 1.2.3\nversion: 3.2.1",
		"nested:\n  version: 1.2.3", "version: BAIT", "version: 192.0." + "2.1", strings.Repeat("\n", 8192) + "version: 1.2.3"} {
		gap(t, drupal.Slot(), tree{drupalCore: drupalRelease, drupalExt: body})
	}
}

func TestComposerOwnership(t *testing.T) {
	golden(t, typo3.Slot(), tree{
		"composer.lock":                      `{"packages":[{"name":"typo3/cms-core","version":"v5.2.1"},{"name":"demo/other","version":"1.0","extra":{"typo3/cms":{"extension-key":"owned"}},"source":{"url":"BAIT"}}]}`,
		"typo3conf/ext/owned/ext_emconf.php": "'version' => '4.3.2',",
		typoExt:                              "'version' => '1.2.3',",
	}, "paper", "plugins")
	golden(t, drupal.Slot(), tree{
		"composer.lock":                        `{"packages":[{"name":"drupal/core","version":"5.2.1"},{"name":"drupal/owned","version":"1.0","dist":{"url":"BAIT"}}]}`,
		"modules/contrib/owned/other.info.yml": "version: 2.3.4",
		drupalExt:                              "version: 1.2.3",
	}, "paper", "plugins")
}

func TestLockLimits(t *testing.T) {
	for _, body := range []string{"", "{", "{}", `{"packages":[],"packages":[]}`, `{"packages":[]}{}`, `{"packages":[{"name":"typo3/cms-core","version":"BAIT"}]}`,
		strings.Repeat(" ", 256<<10) + "{}", strings.Repeat("[", 33) + strings.Repeat("]", 33)} {
		gap(t, typo3.Slot(), tree{"composer.lock": body})
	}
}

func TestKeyLimit(t *testing.T) {
	for _, key := range []string{strings.Repeat("a", 101), "bad@BAIT", "bad BAIT", "bad.BAIT"} {
		got := run(t, typo3.Slot(), tree{typoCore: typoRelease, "typo3conf/ext/" + key + "/ext_emconf.php": typoRelease})
		if got.Status != "truncated" || got.Skipped != 1 {
			t.Fatal("invalid key not counted")
		}
	}
}

func TestCloseFailure(t *testing.T) {
	v := &fixture{t: t, spec: typo3.Slot(), files: tree{typoCore: typoRelease, typoExt: typoRelease}, closeError: typoCore}
	if got := v.run(false); got.Status != "unreadable" || len(got.Components) != 0 {
		t.Fatal("core survived failed close")
	}
	v.closeError = typoExt
	if got := v.run(false); got.Status != "partial" || len(got.Components) != 1 || len(got.Components[0].Components) != 0 {
		t.Fatal("extension survived failed close")
	}
}
