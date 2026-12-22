package readers

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type fakeRoot struct {
	closeErr, fileErr, dirErr error
}

func (f fakeFile) Resolved() string      { return "/file" }
func (f fakeRoot) Stats() fsaccess.Stats { return fsaccess.Stats{} }

func (f fakeRoot) Stat(string) (fsaccess.Info, error) { return fsaccess.Info{Size: 4}, nil }
func (f fakeRoot) ReadDir(string) ([]string, error)   { return nil, f.dirErr }
func (f fakeRoot) Close() error                       { return f.closeErr }
func (f fakeRoot) Open(string) (io.ReadCloser, error) {
	return fakeFile{strings.NewReader("abcd"), f.fileErr}, nil
}

type fakeFile struct {
	*strings.Reader
	err error
}

func (f fakeFile) Close() error        { return f.err }
func (f fakeFile) Info() fsaccess.Info { return fsaccess.Info{Size: 4} }

func fixture(t *testing.T, cfg config.Config, readers ...contract.Reader) *Registry {
	t.Helper()
	p, err := cfg.Names(bytes.Repeat([]byte{7}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(&cfg, p, NewBudget())
	if err != nil {
		t.Fatal(err)
	}
	r.open = func(Place, *view) (root, error) { return fakeRoot{}, nil }
	if len(readers) != 0 {
		r.slots = r.slots[:len(readers)]
		for i, read := range readers {
			r.slots[i].Read = read
			r.slots[i].Files = []string{"/file"}
			r.slots[i].Dirs = []string{"/dir"}
		}
	}
	return r
}

var host = Place{Slot: identity.Host}

func success(in contract.Input) contract.Result {
	_ = in.Files.WithFile("/file", contract.Limits{Read: 4}, func(contract.File) error { return nil })
	return contract.Result{Status: "read"}
}

func TestBuiltInSlots(t *testing.T) {
	r := fixture(t, config.Config{})
	want := strings.Fields(`
osrelease/os/os_release/os-release apt/packages/package_database/packages
apk/packages/package_database/packages:apk rpm/packages/package_database/packages:rpm
runtimes/runtimes/runtimes/runtimes java/runtimes/java_archives/java_archives
gobin/runtimes/go_binaries/go_binaries cargo/tools/tools/tools:cargo
jslock/applications/lockfile/lockfile:jslock pypi/applications/lockfile/lockfile:pypi
tools/tools/tools/tools wordpress/cms/cms_extensions/cms:wordpress shopware/cms/cms_extensions/cms:shopware
typo3/cms/cms_extensions/cms:typo3 drupal/cms/cms_extensions/cms:drupal magento/cms/cms_extensions/cms:magento
joomla/cms/cms_extensions/cms:joomla shopware5/cms/cms_extensions/cms:shopware5
firstspirit/cms/cms_extensions/cms:firstspirit
containers/containers/container_list/containers processes/processes/processes/processes
resources/resources/resources/resources ports/ports/ports/ports programs/programs/programs/programs`)
	if len(r.slots) != len(want) {
		t.Fatal(len(r.slots))
	}
	for i, spec := range r.slots {
		if strings.Join([]string{spec.Family, spec.Group, spec.Kind, spec.Target}, "/") != want[i] || !r.cfg.Enabled(spec.Group) {
			t.Fatalf("slot %d: %+v", i, spec)
		}
		// Isolate the table test from future readers.
		r.slots[i].Read = nil
	}
	got := r.Run(t.Context(), Place{Slot: identity.Host, Applications: []Application{{Key: "site", Dir: "/srv/site"}}})
	if len(got) != len(want)+1 {
		t.Fatal(len(got))
	}
	for _, target := range got {
		if target.Status != "not_collected" || target.Slot != identity.Host {
			t.Fatal(target)
		}
	}
}

func TestDisabledNeverRuns(t *testing.T) {
	for _, cfg := range []config.Config{
		{Collect: []string{}},
		{Collect: []string{"cms", "applications"}, DiscoveryOff: true, DiscoveryCMSOff: true},
	} {
		r := fixture(t, cfg)
		opened := 0
		r.open = func(Place, *view) (root, error) { opened++; return fakeRoot{}, nil }
		for i := range r.slots {
			r.slots[i].Read = success
		}
		for _, target := range r.Run(t.Context(), host) {
			if !slices.Contains([]string{"osrelease", "apt", "apk", "rpm"}, target.Family) && target.Status != "not_collected" {
				t.Fatalf("disabled reader ran: %s", target.Family)
			}
		}
		if len(r.Run(t.Context(), Place{Slot: stringsSlot(), PID: 1})) != 0 {
			t.Fatal("disabled container disclosed")
		}
		if opened != 4 || r.budget.Usage().Containers != 0 {
			t.Fatalf("%d opened roots", opened)
		}
	}
}

func TestBoundAdapters(t *testing.T) {
	r := fixture(t, config.Config{Collect: []string{"ports"}})
	if r.Bind(Adapters{}) == nil {
		t.Fatal("accepted nil adapter")
	}
	for i := range r.slots {
		r.slots[i].Files = []string{"/file"}
	}
	if err := r.Bind(Adapters{Containers: success, Processes: success, Resources: success, WordPress: success, Shopware: success, Ports: func(in contract.Input) contract.Result {
		if len(in.NetworkPIDs) != 0 || in.Names != r.names || in.Slot != identity.Host {
			panic("container data or different policy")
		}
		return success(in)
	}}); err != nil {
		t.Fatal(err)
	}
	for _, target := range r.Run(t.Context(), Place{Slot: identity.Host, NetworkPIDs: []int{55}}) {
		if target.Family == "ports" && target.Status != "read" ||
			target.Family == "containers" && target.Status != "not_collected" ||
			target.Family == "processes" && target.Status != "not_collected" {
			t.Fatal(target)
		}
	}
}

func TestPanicIsLocal(t *testing.T) {
	r := fixture(t, config.Config{}, func(contract.Input) contract.Result { panic("qzmark") }, success)
	got := r.Run(t.Context(), host)
	if got[0].Status != "invalid" || got[1].Status != "read" {
		t.Fatal(got)
	}
}

func TestMalformedReader(t *testing.T) {
	for _, result := range []contract.Result{
		{}, {Status: "qzmark"}, {Status: "truncated"}, {Status: "read", Skipped: 1},
		{Status: "read", Components: []contract.Component{{}}}, {Status: "partial", Skipped: -1},
	} {
		r := fixture(t, config.Config{}, func(contract.Input) contract.Result { return result }, success)
		got := r.Run(t.Context(), host)
		if got[0].Status != "invalid" || got[1].Status != "read" {
			t.Fatal(got)
		}
	}
}

func TestHungReaderAndCancellation(t *testing.T) {
	started := make(chan contract.Input, 1)
	r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
		started <- in
		select {}
	}, success)
	r.timeout = 100 * time.Millisecond
	got := r.Run(t.Context(), host)
	if got[0].Status != "truncated" || got[0].Skipped != 1 || got[1].Status != "read" {
		t.Fatal(got)
	}
	select {
	case late := <-started:
		if late.Budget.Active() || late.Budget.Reserve(1) {
			t.Fatal("expired budget")
		}
		if _, err := late.Files.Stat("/file"); err == nil {
			t.Fatal("late access")
		}
	default:
		t.Fatal("reader not reached")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, target := range r.Run(ctx, host) {
		if target.Status != "truncated" || target.Skipped != 1 {
			t.Fatal(target)
		}
	}
}

func consume(checksum bool) contract.Reader {
	return func(in contract.Input) contract.Result {
		_ = in.Files.WithFile("/file", contract.Limits{Read: 4, Checksum: checksum}, func(file contract.File) error {
			if checksum {
				_, err := file.ReadAt(make([]byte, 4), 0)
				return err
			}
			_, err := file.Read(make([]byte, 4))
			return err
		})
		// Deliberately ignore any errors and claim completeness.
		return contract.Result{Status: "read", Components: []contract.Component{{BOMRef: "a", Type: "library", Name: "demo"}}}
	}
}

func TestSharedExhaustion(t *testing.T) {
	r := fixture(t, config.Config{}, consume(false), success, success)
	r.budget.usage.Bytes = MaxBytes - 3
	for _, target := range r.Run(t.Context(), host) {
		if target.Status != "truncated" || target.Skipped != 1 || len(target.Components) != 0 {
			t.Fatalf("exhausted budget reported %+v", target)
		}
	}
	if r.budget.Usage().Bytes != 1<<30 {
		t.Fatal("overread")
	}
}

func TestChecksumAndRetry(t *testing.T) {
	r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
		success(in)
		return consume(true)(in)
	}, consume(false))
	r.budget.usage.Bytes, r.budget.usage.Checksums = MaxChecksums-2, MaxChecksums-2
	got := r.Run(t.Context(), host)
	if got[0].Status != "truncated" || got[1].Status != "read" {
		t.Fatal(got)
	}
	used := r.budget.Usage()
	if used.Bytes != (256<<20)+2 || used.Checksums != (256<<20)-2 {
		t.Fatal(used)
	}
	used.Containers = 199
	b, err := Resume(used)
	if err != nil || b.Usage() != used || !b.container() || b.container() {
		t.Fatalf("retry reset: %v %v", b, err)
	}
	used.Started = time.Now().Add(-8 * time.Minute)
	b, err = Resume(used)
	if err != nil || b.Active() {
		t.Fatal("expired retry")
	}
	used.Bytes = -1
	if _, err := Resume(used); err == nil {
		t.Fatal("negative handoff")
	}
}

func stringsSlot() identity.SlotKey { return identity.SlotKey(strings.Repeat("a", 64)) }

func TestContainerAndMemoryLimits(t *testing.T) {
	r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
		if !in.Budget.Reserve(128<<20) || in.Budget.Reserve(1) {
			panic("working budget")
		}
		return success(in)
	}, success)
	place := Place{Slot: stringsSlot(), PID: 2}
	r.budget.usage.Containers = 199
	got := r.Run(t.Context(), place)
	if got[0].Status != "truncated" || got[1].Status != "read" || r.budget.Usage().Containers != 200 || r.budget.working != 0 {
		t.Fatal(got)
	}
	for _, target := range r.Run(t.Context(), place) {
		if target.Status != "truncated" || target.Skipped != 1 {
			t.Fatal(target)
		}
	}
	if r.Run(t.Context(), host)[1].Status != "read" {
		t.Fatal("container cap disabled host")
	}
}

func TestCloseAndPathFailures(t *testing.T) {
	err := errors.New("/home/qzmark")
	for _, f := range []fakeRoot{{fileErr: err}, {closeErr: err}, {dirErr: fsaccess.ErrTooLarge}, {dirErr: &fsaccess.Truncated{Count: 7}}} {
		r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
			_, _ = in.Files.ReadDir("/dir")
			return consume(false)(in)
		})
		r.open = func(Place, *view) (root, error) { return f, nil }
		got := r.Run(t.Context(), host)[0]
		if _, ok := f.dirErr.(*fsaccess.Truncated); ok {
			if got.Status != "truncated" || got.Skipped != 7 {
				t.Fatal(got)
			}
		} else if f.dirErr == nil && got.Status != "stale" || f.dirErr != nil && got.Status != "unreadable" || len(got.Components) != 0 {
			t.Fatal(got)
		}
	}
}

func TestFamilyPaths(t *testing.T) {
	r := fixture(t, config.Config{})
	for _, spec := range r.slots {
		v := view{lease: &lease{budget: r.budget, ctx: t.Context()}, spec: spec,
			place: Place{Homes: []string{"/home/a*"}, application: Application{Dir: "/srv/site"}}}
		for _, p := range []string{"/etc/shadow", "/srv/site/wp-config.php", "/home/a*/.npmrc", "/proc/1/stat", "/srv/site/../site/yarn.lock"} {
			if v.allow(p) {
				t.Fatalf("%s allowed %s", spec.Family, p)
			}
		}
		for p, family := range map[string]string{
			"/etc/os-release": "osrelease", "/usr/lib/os-release": "osrelease", "/srv/site/yarn.lock": "jslock",
			"/home/a*/.cargo/.crates2.json": "cargo", "/lib/apk/db/installed": "apk",
		} {
			if v.allow(p) != (spec.Family == family) {
				t.Errorf("%s: wrong permission for %s", spec.Family, p)
			}
		}
		if v.allow("/home/abc/.cargo/.crates2.json") || v.allow("/home/a*") {
			t.Fatal("home expanded or listed")
		}
		if _, err := v.ReadProc(1, "environ", 1); err == nil {
			t.Fatal("unexpected proc access")
		}
	}
}
