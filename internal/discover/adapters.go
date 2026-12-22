package discover

import (
	"errors"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/firstspirit"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/cms"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// The finder has already evaluated the CMS under a verified root, including
// linked releases and custom content locations. Transfer those results to
// this place only. Nothing goes back into the inventory until the registry
// has confirmed the adapter and closed its own root successfully.
func bindCMS(a readers.Adapters, place readers.Place, inv *inventory) readers.Adapters {
	type entry struct {
		dir    string
		result contract.Result
	}
	evidence := map[string]entry{}
	byID := map[string]*detect.Target{}
	for i := range inv.Targets {
		t := &inv.Targets[i]
		if t.Kind == detect.KindCMSExtensions {
			byID[t.ID] = t
		}
	}
	for i, app := range place.Applications {
		if i >= len(inv.Components) {
			break
		}
		root := &inv.Components[i]
		if root.BOMRef != "app:"+app.Key {
			continue
		}
		for _, system := range []string{cms.WordPress, cms.Shopware} {
			id := "cms:" + app.Key + ":" + system
			t := byID[id]
			if t == nil || t.Status == "not_collected" {
				continue
			}
			item := entry{dir: app.Dir, result: contract.Result{Status: t.Status, Skipped: t.Skipped, PrimaryRead: true}}
			root.Components = slices.DeleteFunc(root.Components, func(c bom.Component) bool {
				if !strings.HasPrefix(c.BOMRef+"/", t.RefPrefix) {
					return false
				}
				item.result.Components = append(item.result.Components, c)
				return true
			})
			evidence[id] = item
			t.Status, t.Skipped = "truncated", 1
		}
	}
	adapter := func(system string) contract.Reader {
		return func(in contract.Input) contract.Result {
			item, ok := evidence["cms:"+in.ApplicationKey+":"+system]
			if !ok {
				return contract.Result{Status: "absent"}
			}
			if in.Slot != place.Slot || in.Application != item.dir {
				return contract.Result{Status: "invalid"}
			}
			return item.result
		}
	}
	a.WordPress, a.Shopware = adapter(cms.WordPress), adapter(cms.Shopware)
	return a
}

func truncatedContainers() containers.Report {
	return containers.Report{List: containers.Target{ID: "containers", Kind: "container_list", Status: "truncated", Reasons: []string{"budget_exhausted"}, Skipped: 1}}
}

// In containers composer is read by the registry after CMS evaluation.
// Clear only the provisional core gap, and only on evidence of the core.
func confirmShopware(inv *inventory) {
	for i := range inv.Targets {
		t := &inv.Targets[i]
		if t.Kind != detect.KindCMSExtensions || !strings.HasSuffix(t.ID, ":shopware") || t.Status != "partial" || t.Skipped != 0 || !slices.Equal(t.Reasons, []string{cms.ReasonCoreUnreadable}) {
			continue
		}
		key := strings.TrimSuffix(strings.TrimPrefix(t.ID, "cms:"), ":shopware")
		if !slices.ContainsFunc(inv.Targets, func(r detect.Target) bool { return r.ID == "lockfile:"+key+":composer" && r.Status == "read" }) {
			continue
		}
		for _, root := range inv.Components {
			if root.BOMRef != "app:"+key {
				continue
			}
			for _, c := range root.Components {
				if strings.HasPrefix(c.BOMRef, root.BOMRef+"/composer/") && (c.Name == "shopware/core" || c.Name == "shopware/platform") && c.Version != "" {
					t.Status, t.Reasons = "read", nil
				}
			}
		}
	}
}

// These markers merely nominate the directory for a registered reader.
// Only that reader can confirm the installation and publish its version.
func (f *finder) cmsMarker(dir string, reserved bool) string {
	gap := false
	for _, m := range [][2]string{{"typo3", "typo3/sysext/core/ext_emconf.php"}, {"drupal", "core/lib/Drupal.php"}, {"joomla", "libraries/src/Version.php"}, {"shopware5", "engine/Shopware/Kernel.php"}} {
		_, err := f.files.Stat(f.full(filepath.Join(dir, m[1])))
		if err == nil {
			return m[0]
		}
		gap = gap || !errors.Is(err, fs.ErrNotExist)
	}
	files, err := f.files.ReadDir(f.full(filepath.Join(dir, "server/lib-isolated")))
	if reserved && (gap || err != nil && !errors.Is(err, fs.ErrNotExist)) {
		f.cmsGaps++
	}
	if slices.ContainsFunc(files, firstspirit.Marker) {
		return "firstspirit"
	}
	return ""
}

// A package database cannot stand in for os-release at a container root.
// NewContainer turns the negative result into ErrEmptyRoot.
func noPackageProof(contract.View) (bool, error) { return false, nil }
