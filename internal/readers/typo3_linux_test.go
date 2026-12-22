package readers

import (
	"io"
	"os"
	"path"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/typo3"
)

const classicCore = "/typo3/sysext/core/ext_emconf.php"

func TestTYPO3CoreBoundary(t *testing.T) {
	dir := t.TempDir()
	site := dir + "/site"
	put := func(name, content string) {
		t.Helper()
		if os.MkdirAll(path.Dir(name), 0700) != nil || os.WriteFile(name, []byte(content), 0600) != nil {
			t.Fatal("fixture")
		}
	}
	put(dir+"/typo3_src-13.4.42"+classicCore, "'version' => '9.9.9',")
	put(site+"/typo3conf/ext/paper/ext_emconf.php", "'version' => '1.2.3',")
	if os.Symlink("../typo3_src-13.4.42", site+"/typo3_src") != nil || os.Symlink("typo3_src/typo3", site+"/typo3") != nil {
		t.Fatal("links")
	}
	for _, hidden := range []bool{false, true} {
		p := host
		p.Applications = []Application{{Dir: site, Key: "site", Discovered: true}}
		r := fixture(t, config.Config{NoNames: hidden})
		r.slots = []contract.Spec{typo3.Slot()}
		denied, opened := false, false
		r.open = func(p Place, v *view) (root, error) {
			return fsaccess.NewHost(fsaccess.Policy{
				Allow: v.allow, LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" },
				Listed: func(p string) bool { return v.derived == p },
				Trace: func(op, name string) {
					if op == "deny" && name == site+classicCore {
						denied = true
					}
					if op == "open" && name == dir+"/typo3_src-13.4.42"+classicCore {
						opened = true
					}
				},
			})
		}
		rows := r.Run(t.Context(), p)
		if len(rows) != 1 {
			t.Fatal("missing target")
		}
		got := rows[0]
		if !denied || opened || got.Status != "partial" || got.Reason != "core_unreadable" ||
			got.Skipped != 1 || got.LinksOutside != 0 || len(got.Components) != 1 ||
			got.Components[0].Version != "1.2.3" || (got.Components[0].Name == "paper") == hidden {
			t.Fatal("denied core", got.Status, got.Reason, got.Skipped)
		}
	}
}

type coreFailure struct {
	fakeRoot
	err error
}

func (f coreFailure) Open(string) (io.ReadCloser, error) { return nil, f.err }

func TestTYPO3DenialScope(t *testing.T) {
	const site = "/srv/site"
	for _, tc := range []struct {
		family, file string
		err          error
		status       string
	}{
		{"typo3", "/composer.lock", fsaccess.ErrDenied, "unreadable"},
		{"typo3", "/typo3_src" + classicCore, fsaccess.ErrDenied, "unreadable"},
		{"typo3", "/public" + classicCore, fsaccess.ErrDenied, "unreadable"},
		{"drupal", classicCore, fsaccess.ErrDenied, "unreadable"},
		{"typo3", classicCore, fsaccess.ErrUnreadable, "unreadable"},
		{"typo3", classicCore, fsaccess.ErrChanged, "stale"},
		{"typo3", classicCore, fsaccess.ErrMountSkipped, "unreadable"},
	} {
		p := host
		p.application = Application{Dir: site, Key: "site"}
		r := fixture(t, config.Config{})
		r.open = func(Place, *view) (root, error) { return coreFailure{err: tc.err}, nil }
		spec := typo3.Slot()
		spec.Family = tc.family
		spec.Read = func(in contract.Input) contract.Result {
			_ = in.Files.WithFile(site+tc.file, contract.Limits{Read: 1}, func(contract.File) error { return nil })
			return contract.Result{Status: "read"}
		}
		got := r.runOne(t.Context(), p, spec, r.timeout, nil)
		if got.Status != tc.status || got.Reason == "core_unreadable" || got.Skipped != 0 ||
			tc.err == fsaccess.ErrMountSkipped && got.Reason != "mount_skipped" {
			t.Fatal("misclassified fixed path", got.Status, got.Reason)
		}
	}
}
