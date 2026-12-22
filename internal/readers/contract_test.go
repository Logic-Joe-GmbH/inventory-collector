package readers

import (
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

func TestApplicationAndProgramScope(t *testing.T) {
	r := fixture(t, config.Config{})
	p := Place{Slot: identity.Host, Applications: []Application{{Key: "one", Dir: "/srv/a"}, {Key: "two", Dir: "/srv/b"}},
		Programs: []Program{{Key: "a", Path: "/opt/a"}, {Key: "b", Path: "/opt/b"}}}
	for i := range r.slots {
		spec := &r.slots[i]
		spec.Files = []string{"/file", "@app/file"}
		spec.Find, spec.Finalize = nil, nil
		spec.Read = func(in contract.Input) contract.Result {
			if in.Now != r.budget.Usage().Started.UTC() || in.Names != r.names {
				panic("not the shared inputs")
			}
			if spec.Family == "gobin" || spec.Family == "programs" {
				if !slices.Equal(in.Programs, p.Programs) {
					panic("wrong program list")
				}
				in.Programs[0].Key = "mutated"
			} else if len(in.Programs) != 0 {
				panic("program access")
			}
			if in.Application != "" {
				if !slices.ContainsFunc(p.Applications, func(a Application) bool {
					return a.Key == in.ApplicationKey && a.Dir == in.Application
				}) {
					panic("wrong application")
				}
			} else if spec.Group == "cms" || spec.Group == "applications" {
				panic("missing application")
			}
			if in.Application != "" {
				_ = in.Files.WithFile(in.Application+"/file", contract.Limits{Read: 4}, func(contract.File) error { return nil })
				return contract.Result{Status: "read"}
			}
			return success(in)
		}
	}
	ids := map[string]bool{}
	for _, target := range r.Run(t.Context(), p) {
		if target.Status != "read" || ids[target.ID] {
			t.Fatal(target)
		}
		ids[target.ID] = true
	}
	for _, id := range []string{"lockfile:one:jslock", "lockfile:two:pypi", "cms:one:joomla", "cms:two:wordpress",
		"java_archives", "java_archives:one", "java_archives:two", "go_binaries", "programs"} {
		if !ids[id] {
			t.Fatal(id)
		}
	}
	if len(ids) != 36 || p.Programs[0].Key != "a" {
		t.Fatal(ids)
	}
	for _, item := range LockfilePatterns() {
		if item.Family == "" || item.Kind == "" || item.Pattern == "" || strings.HasPrefix(item.Pattern, "/") {
			t.Fatal(item)
		}
	}
}

type listedRoot struct {
	fakeRoot
	err error
}

func (f listedRoot) ReadDir(string) ([]string, error) {
	return []string{".env", ".git-credentials", ".ssh", "entry", "secretstorage-3.3.3.dist-info"}, nil
}

func (f listedRoot) Open(p string) (io.ReadCloser, error) {
	if p == "/dir/entry" || p == "/side" {
		return nil, f.err
	}
	return f.fakeRoot.Open(p)
}

func TestListedVersusFixed(t *testing.T) {
	for _, test := range []struct {
		err           error
		listed, fixed string
	}{
		{fsaccess.ErrNotRegular, "partial", "unreadable"},
		{fsaccess.ErrHardlink, "partial", "unreadable"},
		{contract.ErrNotExist, "read", "absent"},
		{contract.ErrDenied, "unreadable", "unreadable"},
		{contract.ErrUnreadable, "unreadable", "unreadable"},
		{fsaccess.ErrTooLarge, "unreadable", "unreadable"},
		{fsaccess.ErrChanged, "stale", "stale"},
	} {
		for _, listed := range []bool{false, true} {
			r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
				if listed {
					names, err := in.Files.ReadDir("/dir")
					if err != nil || !slices.Equal(names, []string{"entry", "secretstorage-3.3.3.dist-info"}) {
						panic("directory filter")
					}
				}
				_ = in.Files.WithFile("/dir/entry", contract.Limits{Read: 4}, func(contract.File) error { return nil })
				return contract.Result{Status: "read"}
			})
			r.slots[0].Files = []string{"/dir/entry", "/dir/*.dist-info/METADATA"}
			r.open = func(Place, *view) (root, error) { return listedRoot{err: test.err}, nil }
			got := r.Run(t.Context(), host)[0]
			want := test.fixed
			if listed {
				want = test.listed
			}
			if got.Status != want || got.Skipped != 0 && want != "partial" || want == "partial" && got.Skipped != 1 {
				t.Fatal(listed, test, got)
			}
		}
	}
}

func TestEvidenceAndSideFiles(t *testing.T) {
	for mode, status := range map[string]string{
		"nothing": "absent", "stat": "absent", "dir": "read", "proc": "read", "only side": "absent",
		"bad side": "read", "bad close": "stale", "file": "read",
	} {
		r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
			switch mode {
			case "dir":
				_, _ = in.Files.ReadDir("/dir")
			case "stat":
				_, _ = in.Files.Stat("/file")
			case "proc":
				_, _ = in.Files.ReadProc(1, "stat", 65536)
			case "bad side", "bad close", "only side":
				if mode != "only side" {
					_, _ = in.Files.ReadDir("/dir")
				}
				_ = in.Files.WithFile("/side", contract.Limits{Read: 4}, func(contract.File) error { return nil })
			case "file":
				return success(in)
			}
			return contract.Result{Status: "read"}
		})
		r.slots[0].SideFiles = []string{"/side"}
		switch mode {
		case "proc":
			r.slots[0].Family, r.slots[0].Group = "processes", "processes"
		case "bad side":
			r.open = func(Place, *view) (root, error) { return listedRoot{err: contract.ErrUnreadable}, nil }
		case "bad close":
			r.open = func(Place, *view) (root, error) { return fakeRoot{fileErr: errors.New("qzmark")}, nil }
		}
		got := r.Run(t.Context(), host)[0]
		if got.Status != status || mode == "bad side" && got.SideFailures != 1 ||
			mode == "bad close" && (got.SideFailures != 0 || r.budget.Usage().Opens != 4) {
			t.Fatal(mode, got)
		}
	}
}

func TestReaderLimits(t *testing.T) {
	for mode, status := range map[string]string{
		"exact": "read", "memory": "truncated", "working": "truncated", "listed": "truncated", "cumulative": "unreadable",
	} {
		var err error
		r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
			limits := contract.Limits{Read: 4, Memory: 4}
			switch mode {
			case "memory":
				limits.Memory = 3
			case "working":
				limits.Memory = MaxWorking + 1
			case "listed":
				_, _ = in.Files.ReadDir("/dir")
				limits.Read = 3
			}
			err = in.Files.WithFile("/dir/entry", limits, func(file contract.File) error {
				if mode == "cumulative" {
					_, _ = file.ReadAt(make([]byte, 3), 0)
					_, e := file.Read(make([]byte, 2))
					return e
				}
				data, e := contract.ReadAll(file, 4)
				if mode == "exact" && string(data) != "abcd" {
					panic("content")
				}
				return e
			})
			return contract.Result{Status: "read"}
		})
		r.slots[0].Files = []string{"/dir/entry"}
		r.open = func(Place, *view) (root, error) { return orderingRootWithList{}, nil }
		got := r.Run(t.Context(), host)[0]
		if got.Status != status || r.budget.working != 0 || status == "truncated" && got.Skipped != 1 ||
			mode == "exact" && err != nil || (mode == "memory" || mode == "working") && !errors.Is(err, contract.ErrBudget) ||
			(mode == "cumulative" || mode == "listed") && !errors.Is(err, contract.ErrTooLarge) {
			t.Fatal(mode, got, err)
		}
	}
}

type orderingRootWithList struct{ fakeRoot }

func (orderingRootWithList) ReadDir(string) ([]string, error) { return []string{"entry"}, nil }

func TestHangingReservation(t *testing.T) {
	attempts := 0
	r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
		attempts++
		in.Budget.Reserve(42)
		select {}
	}, success)
	r.timeout = 100 * time.Millisecond
	for _, p := range []Place{host, {Slot: stringsSlot(), PID: 9}} {
		got := r.Run(t.Context(), p)
		if got[0].Status != "truncated" || got[0].Reason != "budget_exhausted" || got[0].Skipped != 1 ||
			got[1].Status != "read" || !r.Hung() || attempts != 1 || r.budget.working != 42 {
			t.Fatal(got)
		}
	}
}

func TestAptPausesForLockfiles(t *testing.T) {
	for _, stuck := range []bool{false, true} {
		release := make(chan struct{})
		r := fixture(t, config.Config{})
		r.timeout = 150 * time.Millisecond
		r.slots = []contract.Spec{{
			Family: "apt", Group: "packages", Dirs: []string{"/var/lib/dpkg/status.d"},
			Read: func(in contract.Input) contract.Result {
				_, _ = in.Files.ReadDir("/var/lib/dpkg/status.d")
				return contract.Result{Status: "read"}
			},
		}}
		for i, family := range []string{"jslock", "pypi", "third"} {
			r.slots = append(r.slots, contract.Spec{
				Family: family, Group: "applications", Target: "lockfile:" + family, Files: []string{"/file"},
				Read: func(in contract.Input) contract.Result {
					if stuck && i == 0 {
						<-release
					} else if in.Slot == identity.Host {
						time.Sleep(70 * time.Millisecond)
					}
					return success(in)
				},
			})
		}
		for _, p := range []Place{host, {Slot: stringsSlot(), PID: 9}} {
			p.Applications = []Application{{Key: "one", Dir: "/one"}}
			got := r.Run(t.Context(), p)
			if len(got) != 4 {
				t.Fatal(len(got))
			}
			for _, target := range got {
				want := "read"
				if stuck && target.Family == "jslock" {
					want = "truncated"
				}
				if target.Status != want {
					t.Fatal(stuck, target.Family, target.Status)
				}
			}
		}
		close(release)
	}
}

func TestYieldCancellationIsBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	l := &lease{budget: NewBudget(), ctx: ctx, yield: make(chan chan struct{})}
	v := view{lease: l, spec: contract.Spec{Dirs: []string{"/var/lib/dpkg/status.d"}}}
	go func() { <-l.yield; cancel() }()
	_, err := v.ReadDir("/var/lib/dpkg/status.d")
	if !errors.Is(err, contract.ErrBudget) || v.failed {
		t.Fatal(err)
	}
}

func TestCMSAndConfiguredApplications(t *testing.T) {
	p := host
	p.Applications = []Application{{Key: "admin", Dir: "/one"}, {Key: "auto", Dir: "/two", Discovered: true}}
	for _, collect := range [][]string{nil, {"applications", "tools", "cms"}, {"tools", "cms"}} {
		r := fixture(t, config.Config{DiscoveryOff: true, Collect: collect})
		var order []string
		r.slots = nil
		for _, family := range []string{"tools", "applications", "cms"} {
			r.slots = append(r.slots, contract.Spec{
				Family: family, Group: family, Target: family, Files: []string{"/file"},
				Read: func(in contract.Input) contract.Result {
					order = append(order, family+in.ApplicationKey)
					return success(in)
				},
			})
		}
		r.Run(t.Context(), p)
		want := []string{"cmsadmin", "cmsauto", "tools"}
		if collect == nil || slices.Contains(collect, "applications") {
			want = append([]string{"applicationsadmin"}, want...)
		}
		if !slices.Equal(order, want) {
			t.Fatal(order)
		}
	}
}

func TestProcessCheckLease(t *testing.T) {
	r := fixture(t, config.Config{}, success)
	r.timeout = 100 * time.Millisecond
	done := make(chan bool, 1)
	p := Place{Slot: stringsSlot(), PID: 7}
	calls := 0
	p.CheckProcess = func(ctx context.Context) error {
		calls++
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
			return nil
		}
	}
	r.open = func(p Place, v *view) (root, error) {
		err := v.checkProcess()
		done <- err != nil && errors.Is(v.checkProcess(), contract.ErrBudget) && calls == 1
		return nil, contract.ErrBudget
	}
	got := r.Run(t.Context(), p)[0]
	if got.Status != "truncated" || !<-done {
		t.Fatal("late process access")
	}
}

func TestPrimaryProof(t *testing.T) {
	for _, mode := range []string{"component", "pending", "unbound", "bound", "missing", "empty"} {
		read := func(in contract.Input) contract.Result {
			_, _ = in.Files.Stat("/file")
			res := contract.Result{Status: "read", PrimaryRead: mode == "bound" || mode == "unbound"}
			c := candidate("demo", "/usr/local/bin/demo")
			switch mode {
			case "pending":
				res.Unproven = []contract.UnprovenComponent{c}
			case "empty":
			default:
				res.Components = []contract.Component{c.Component}
			}
			return res
		}
		r := fixture(t, config.Config{}, read)
		r.slots[0].Family = "ports"
		if mode == "bound" || mode == "missing" {
			if err := r.Bind(Adapters{read, read, read, read, read, read}); err != nil {
				t.Fatal(err)
			}
		}
		want := "invalid"
		switch mode {
		case "bound":
			want = "read"
		case "empty":
			want = "absent"
		}
		got := r.Run(t.Context(), host)[0]
		if got.Status != want || (len(got.Components) == 1) != (mode == "bound") {
			t.Fatal(mode, got.Status)
		}
	}
}

func TestCoveredHostOnly(t *testing.T) {
	r := fixture(t, config.Config{})
	r.slots = []contract.Spec{{Family: "jslock", Group: "applications", Target: "lockfile:jslock", Files: []string{"/file"},
		Read: func(in contract.Input) contract.Result {
			var want []string
			if in.Slot == identity.Host && in.ApplicationKey == "one" {
				want = []string{"package-lock.json", "pnpm-lock.yaml", "composer.lock"}
			}
			if !slices.Equal(in.Covered, want) {
				panic("coverage")
			}
			return success(in)
		}}}
	for _, p := range []Place{host, {Slot: stringsSlot(), PID: 9}} {
		p.Applications = []Application{
			{Key: "one", Dir: "/one", Covered: []string{"package-lock.json", "pnpm-lock.yaml", "composer.lock", "yarn.lock"}},
			{Key: "two", Dir: "/two"},
		}
		got := r.Run(t.Context(), p)
		if len(got) != 2 || got[0].Status != "read" || got[1].Status != "read" {
			t.Fatal("wrong coverage")
		}
	}
}

func TestSourceContract(t *testing.T) {
	s := contract.Spec{Kind: "package_database"}
	r := contract.Result{Status: "read", Candidates: "stale", CandidateReasons: []string{"lists_stale"}, Sources: []contract.Source{{Pocket: "security"}}}
	if !validResult(s, r) || validResult(contract.Spec{}, r) {
		t.Fatal("package-only fields")
	}
	for _, bad := range []contract.Result{
		{Status: "read", Candidates: "unknown"}, {Status: "read", Reason: "path_changed"},
		{Status: "read", CandidateReasons: []string{"qzmark"}}, {Status: "read", Sources: []contract.Source{{Pocket: "qzmark"}}},
	} {
		if validResult(s, bad) {
			t.Fatal("invalid source")
		}
	}
}
