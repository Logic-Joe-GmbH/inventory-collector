package readers

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// A CMS marker reaches the registry independently of the application finder.
// Never open a host root or a container. Count even unsuccessful metadata calls.
const lockSite = "/synthetic/site"

type cmsLockRoot struct {
	fakeRoot
	files    map[string]string
	requests []string
}

type cmsLockFile struct {
	*strings.Reader
	name string
}

func (f cmsLockFile) Resolved() string    { return f.name }
func (f cmsLockFile) Info() fsaccess.Info { return fsaccess.Info{Size: f.Size()} }
func (f cmsLockFile) Close() error        { return nil }

func (r *cmsLockRoot) Stat(p string) (fsaccess.Info, error) {
	r.requests = append(r.requests, "stat "+p)
	return fsaccess.Info{}, contract.ErrNotExist
}

func (r *cmsLockRoot) ReadDir(p string) ([]string, error) {
	r.requests = append(r.requests, "list "+p)
	return nil, contract.ErrNotExist
}

func (r *cmsLockRoot) Open(p string) (io.ReadCloser, error) {
	r.requests = append(r.requests, "open "+p)
	body, ok := r.files[p]
	if !ok {
		return nil, contract.ErrNotExist
	}
	return cmsLockFile{strings.NewReader(body), p}, nil
}

func TestCMSLockScope(t *testing.T) {
	manual := []config.Application{{Path: lockSite, Kind: []string{"composer"}}}
	for _, tc := range []struct {
		name       string
		cfg        config.Config
		configured bool
		covered    string
		allow      bool
	}{
		{name: "cms-only", cfg: config.Config{Collect: []string{"cms", "containers"}}},
		{name: "single-marker", cfg: config.Config{Collect: []string{"cms", "containers"}}},
		{name: "restricted-view"},
		{name: "discovery-off", cfg: config.Config{DiscoveryOff: true}},
		{name: "other-manual-site", cfg: config.Config{DiscoveryOff: true, Applications: []config.Application{{Path: "/synthetic/other", Kind: []string{"composer"}}}}},
		{name: "manual-excluded", cfg: config.Config{Collect: []string{"cms"}, Applications: manual}, configured: true, covered: "composer.lock"},
		{name: "manual-npm", cfg: config.Config{DiscoveryOff: true, Applications: []config.Application{{Path: lockSite, Kind: []string{"npm"}}}}, configured: true, covered: "package-lock.json"},
		{name: "manual-composer", cfg: config.Config{DiscoveryOff: true, Applications: manual}, configured: true, covered: "composer.lock", allow: true},
		{name: "selected", cfg: config.Config{Collect: []string{"cms", "applications", "containers"}}, allow: true},
		{name: "default", allow: true},
		{name: "cms-off", cfg: config.Config{DiscoveryCMSOff: true}},
	} {
		for _, hidden := range []bool{false, true} {
			for _, container := range []bool{false, true} {
				if container && tc.configured {
					continue // Explicit entries are host-only.
				}
				t.Run(fmt.Sprintf("%s/hidden=%t/container=%t", tc.name, hidden, container), func(t *testing.T) {
					cfg := tc.cfg
					cfg.NoNames = hidden
					r := fixture(t, cfg)
					r.slots = slices.DeleteFunc(r.slots, func(s contract.Spec) bool {
						return s.Group != "cms" || !slices.Contains(s.Files, "@app/composer.lock")
					})
					if tc.name == "restricted-view" {
						for i := range r.slots {
							r.slots[i].Files = slices.DeleteFunc(r.slots[i].Files, func(p string) bool { return p == "@app/composer.lock" })
						}
					}
					app := Application{Key: "site", Dir: lockSite, Discovered: !tc.configured}
					if tc.covered != "" {
						app.Covered = []string{tc.covered}
					}
					p := Place{Slot: identity.Host, Applications: []Application{app}}
					if container {
						p.Slot, p.PID = stringsSlot(), 7
					}
					rootFS := &cmsLockRoot{files: map[string]string{
						lockSite + "/composer.lock":                    `{"packages":[{"name":"magento/product-community-edition","version":"2.4.7"}]}`,
						lockSite + "/engine/Shopware/Kernel.php":       "'version' => '5.7.20',",
						lockSite + "/typo3/sysext/core/ext_emconf.php": "'version' => '13.4.1',",
						lockSite + "/core/lib/Drupal.php":              "const VERSION = '10.3.2';",
					}}
					if tc.name == "single-marker" {
						delete(rootFS.files, lockSite+"/typo3/sysext/core/ext_emconf.php")
						delete(rootFS.files, lockSite+"/core/lib/Drupal.php")
					}
					var granted []string
					r.open = func(_ Place, v *view) (root, error) {
						if v.allow(lockSite + "/composer.lock") {
							granted = append(granted, v.spec.Family)
						}
						return rootFS, nil
					}
					rows := r.Run(t.Context(), p)
					if len(rows) != 4 {
						t.Fatalf("expected all four CMS readers, got %d", len(rows))
					}
					opens := 0
					for _, request := range rootFS.requests {
						if strings.HasSuffix(request, "/composer.lock") {
							if !tc.allow {
								t.Fatalf("forbidden Composer request: %s", request)
							}
							if strings.HasPrefix(request, "open ") {
								opens++
							}
						}
					}
					if tc.allow && (opens != 4 || len(granted) != 4) || !tc.allow && len(granted) != 0 {
						t.Fatalf("unexpected root permissions %v, opens %d", granted, opens)
					}
					if cfg.DiscoveryCMSOff && len(rootFS.requests) != 0 {
						t.Fatal("disabled CMS accessed files")
					}
					for _, row := range rows {
						if cfg.DiscoveryCMSOff || (!tc.allow && row.Family == "magento") || (tc.name == "single-marker" && row.Family != "shopware5") {
							if row.Status != "not_collected" || len(row.Components) != 0 {
								t.Fatal("unproven CMS", row.Family, row.Status)
							}
							continue
						}
						status := "partial"
						if tc.allow {
							status = "read"
						}
						version := map[string]string{"shopware5": "5.7.20", "drupal": "10.3.2", "typo3": "13.4.1", "magento": "2.4.7"}
						if row.Status != status || len(row.Components) != 1 || row.Components[0].Version != version[row.Family] || len(row.Components[0].Components) != 0 {
							t.Fatal("unexpected core or coverage", row.Family, row.Status)
						}
					}
				})
			}
		}
	}
}
