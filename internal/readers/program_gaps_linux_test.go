package readers

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/gobin"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/programs"
)

// Relocate only the built-in search directories into an isolated fixture.
// ExecStart paths already point to the fixture or the test container's device.
type serviceTree struct {
	root
	base string
}

func (s serviceTree) mapped(p string) string {
	if slices.Contains(programs.Slot().Dirs, path.Dir(p)) {
		return s.base + p
	}
	return p
}

func (s serviceTree) ReadDir(p string) ([]string, error) { return s.root.ReadDir(s.base + p) }
func (s serviceTree) Stat(p string) (fsaccess.Info, error) {
	return s.root.Stat(s.mapped(p))
}

func (s serviceTree) Open(p string) (io.ReadCloser, error) {
	return s.root.Open(s.mapped(p))
}

func serviceFixture(t *testing.T) func(error) {
	return func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
}

func servicePrograms(t *testing.T) string {
	t.Helper()
	must := serviceFixture(t)
	dir := t.TempDir()
	self, err := os.Executable()
	must(err)
	binary, err := os.ReadFile(self)
	must(err)
	must(os.WriteFile(dir+"/demo-go", binary, 0755))
	must(os.WriteFile(dir+"/demo", []byte("plain program"), 0755))
	return dir
}

func serviceRegistry(t *testing.T, base string, hidden bool, trace func(string, string)) *Registry {
	t.Helper()
	r := fixture(t, config.Config{NoNames: hidden})
	r.slots = []contract.Spec{gobin.Slot(), programs.Slot()}
	r.open = func(_ Place, v *view) (root, error) {
		fs, err := fsaccess.NewHost(fsaccess.Policy{
			LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" },
			Allow:        func(p string) bool { return v.allow(strings.TrimPrefix(p, base)) },
			Listed:       func(p string) bool { return v.derived == strings.TrimPrefix(p, base) },
			Trace:        trace,
		})
		return serviceTree{fs, base}, err
	}
	return r
}

func TestProgramSearchGaps(t *testing.T) {
	must := serviceFixture(t)
	dir := servicePrograms(t)
	must(os.Symlink("demo", dir+"/alias"))
	must(os.Symlink("loop", dir+"/loop"))
	must(os.Symlink("credentials-qzmark", dir+"/blocked"))
	must(syscall.Mkfifo(dir+"/pipe", 0600))
	must(os.Mkdir(dir+"/secrets", 0700))
	for _, p := range []string{"/credentials-qzmark", "/secrets/run"} {
		must(os.WriteFile(dir+p, []byte("qzmark"), 0755))
	}

	for _, tc := range []struct {
		name, target string
		filtered     bool
		wantGaps     int
	}{
		{"control", "", false, 0},
		{"name", dir + "/credentials-qzmark", false, 1},
		{"directory", dir + "/secrets/run", false, 1},
		{"link", dir + "/blocked", false, 1},
		{"loop", dir + "/loop", false, 1},
		{"fifo", dir + "/pipe", false, 1},
		{"device", "/dev/zero", false, 1},
		{"filtered", "", true, 4},
		{"combined", dir + "/pipe", true, 5},
		{"global", "", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			must := serviceFixture(t)
			base := t.TempDir()
			dirs := programs.Slot().Dirs
			for i, d := range dirs {
				must(os.MkdirAll(base+d, 0755))
				if tc.filtered {
					if i%2 == 0 {
						must(os.WriteFile(base+d+"/shadow-qzmark.service", []byte("qzmark"), 0600))
					} else {
						must(os.Mkdir(base+d+"/credentials-qzmark.service.d", 0755))
					}
				}
			}
			must(os.MkdirAll(base+"/usr/local/bin", 0755))
			must(os.MkdirAll(base+"/opt", 0755))
			must(os.WriteFile(base+"/usr/local/bin/shadow-qzmark.service", nil, 0600))
			units := base + dirs[0] + "/"
			unit := func(name, target string) {
				must(os.WriteFile(units+name+".service", []byte("[Service]\nExecStart="+target+"\n"), 0600))
			}
			unit("plain", dir+"/demo")
			unit("alias", dir+"/alias")
			unit("go", dir+"/demo-go")
			must(os.Symlink("go.service", units+"other.service"))
			must(os.Symlink("/dev/null", units+"null.service"))
			must(os.Symlink("null.service", units+"masked.service"))
			must(os.WriteFile(units+"shadow-qzmark.socket", nil, 0600))
			if tc.target != "" {
				unit("bad", tc.target)
			}
			count := 1
			if tc.name == "global" {
				must(os.Mkdir(units+"service.d", 0755))
				must(os.Symlink("service.d", units+"plain.service.d"))
				count = 0
			}
			for _, hidden := range []bool{false, true} {
				denied := false
				r := serviceRegistry(t, base, hidden, func(op, p string) {
					if strings.Contains(p, "qzmark") || p == dir+"/secrets/run" || p == "/dev/null" {
						t.Errorf("filtered path reached %s", op)
					}
					if p == tc.target && op == "deny" {
						denied = true
					}
					if p == tc.target && op == "open" {
						t.Error("opened rejected program")
					}
				})
				got := r.Run(t.Context(), host)
				if len(got) != 2 || got[0].Family != "gobin" || got[1].Family != "programs" {
					t.Fatal("missing consumers")
				}
				if tc.target != "" && tc.name != "name" && tc.name != "directory" && !denied {
					t.Error("missing checked rejection")
				}
				status := "read"
				if tc.wantGaps != 0 {
					status = "partial"
				}
				for _, g := range got {
					t.Logf("hidden=%t %s %s/%d components=%d", hidden, g.Family, g.Status, g.Skipped, len(g.Components))
					if g.Status != status || g.Skipped != tc.wantGaps || len(g.Components) != count || g.AccessReason != "" {
						t.Errorf("want %s/%d with %d components, access=%q", status, tc.wantGaps, count, g.AccessReason)
					}
					if len(g.Components) == 1 && (g.Family == "programs" && len(g.Components[0].Hashes) != 1 ||
						g.Family == "gobin" && len(g.Components[0].Components) == 0) {
						t.Error("missing checksum or Go evidence")
					}
					data, err := json.Marshal(g)
					must(err)
					if bytes.Contains(data, []byte("qzmark")) {
						t.Error("filtered name or content disclosed")
					}
				}
			}
		})
	}
}

func TestMergedUsrFilteredUnits(t *testing.T) {
	dir := servicePrograms(t)
	for _, tc := range []struct {
		name     string
		service  bool
		dropIn   bool
		separate bool
		invalid  int
		empty    bool
		want     int
	}{
		{name: "control"},
		{name: "service", service: true, want: 1},
		{name: "dropin", dropIn: true, want: 1},
		{name: "both", service: true, dropIn: true, want: 2},
		{name: "separate", service: true, dropIn: true, separate: true, want: 4},
		{name: "invalid-only", invalid: 1, empty: true, want: 1},
		{name: "invalid-filtered", invalid: 1, service: true, want: 2},
		{name: "invalid-multiple", invalid: 2, service: true, dropIn: true, want: 4},
		{name: "invalid-separate", invalid: 1, separate: true, service: true, want: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			must := serviceFixture(t)
			base := t.TempDir()
			if !tc.separate {
				must(os.MkdirAll(base+"/usr/lib", 0755))
				must(os.Symlink("usr/lib", base+"/lib"))
			}
			for _, d := range programs.Slot().Dirs {
				must(os.MkdirAll(base+d, 0755))
			}
			for _, lib := range []string{"/usr/lib", "/lib"} {
				units := base + lib + "/systemd/system/"
				if tc.service {
					must(os.WriteFile(units+"shadow-qzmark.service", []byte("qzmark"), 0600))
				}
				if tc.dropIn {
					must(os.Mkdir(units+"credentials-qzmark.service.d", 0755))
				}
				bad := []string{"bad\xffqzmark.service", "bad\nqzmark.service"}
				for _, name := range bad[:tc.invalid] {
					must(os.WriteFile(units+name, nil, 0600))
				}
				if !tc.separate {
					break
				}
			}
			components := 0
			if !tc.empty {
				components = 1
				for _, exe := range []string{"demo", "demo-go"} {
					unit := base + "/usr/lib/systemd/system/" + exe + ".service"
					must(os.WriteFile(unit, []byte("[Service]\nExecStart="+dir+"/"+exe+"\n"), 0600))
				}
			}
			for _, hidden := range []bool{false, true} {
				listings := 0
				r := serviceRegistry(t, base, hidden, func(op, p string) {
					if strings.Contains(p, "qzmark") {
						t.Errorf("filtered entry reached %s", op)
					}
					if op == "list" && strings.HasSuffix(p, "/systemd/system") {
						listings++
					}
				})
				for run := 1; run <= 2; run++ {
					got := r.Run(t.Context(), host)
					if listings != 4*run || len(got) != 2 || got[0].Family != "gobin" || got[1].Family != "programs" {
						t.Fatalf("unexpected listings or consumers: %d, %d", listings, len(got))
					}
					status := "partial"
					if tc.want == 0 {
						status = "read"
					} else if tc.invalid > 0 {
						status = "truncated"
					}
					for _, g := range got {
						t.Logf("hidden=%t run=%d %s %s/%d components=%d", hidden, run, g.Family, g.Status, g.Skipped, len(g.Components))
						if g.Status != status || g.Skipped != tc.want || len(g.Components) != components {
							t.Errorf("want %s/%d and %d components", status, tc.want, components)
						}
					}
					data, err := json.Marshal(got)
					must(err)
					if bytes.Contains(data, []byte("qzmark")) {
						t.Error("filtered entry disclosed")
					}
				}
			}
		})
	}
}

// An embedded Root must not let a caller bypass the wrapper's ReadDir.
type unitListing struct {
	*fsaccess.Root
	dir   string
	mode  string
	calls int
}

func (u *unitListing) Stats() fsaccess.Stats {
	stats := u.Root.Stats()
	if u.mode == "unknown" {
		return fsaccess.Stats{InvalidNames: stats.InvalidNames}
	}
	return stats
}

func (u *unitListing) ReadDir(string) ([]string, error) {
	u.calls++
	if u.calls == 2 {
		switch u.mode {
		case "cached":
			return []string{"ok.service", "shadow.service"}, nil
		case "changed":
			return nil, fsaccess.ErrChanged
		case "multiple":
			if _, err := u.Root.ReadDir(u.dir); err != nil {
				return nil, err
			}
		}
	}
	names, err := u.Root.ReadDir(u.dir)
	if u.calls == 2 && u.mode == "truncated" && err == nil {
		return names, &fsaccess.Truncated{Count: 3}
	}
	return names, err
}

func TestProgramDirectoryProof(t *testing.T) {
	for _, mode := range []string{"complete", "cached", "multiple", "truncated", "changed", "budget", "unknown", "invalid-first", "filtered-first"} {
		t.Run(mode, func(t *testing.T) {
			must := serviceFixture(t)
			dir := t.TempDir()
			must(os.WriteFile(dir+"/ok.service", nil, 0600))
			first, later := "/shadow.service", "/bad\xff.service"
			if mode == "invalid-first" {
				first, later = later, first
			}
			must(os.WriteFile(dir+first, nil, 0600))
			if mode != "invalid-first" && mode != "filtered-first" {
				must(os.WriteFile(dir+later, nil, 0600))
				later = ""
			}
			fs, err := fsaccess.NewHost(fsaccess.Policy{
				LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" },
				Allow:        func(p string) bool { return p == dir },
			})
			must(err)
			defer func() { must(fs.Close()) }()
			tree := &unitListing{Root: fs, dir: dir, mode: mode}
			l := &lease{budget: NewBudget(), ctx: t.Context()}
			v := view{fs: tree, lease: l, spec: programs.Slot(), probes: map[string]Program{}}
			if mode == "budget" && !l.Reserve(MaxWorking-1) {
				t.Fatal("cannot set budget")
			}
			for i, p := range v.spec.Dirs[2:] {
				// For the same directory a second kind of gap can appear
				// between the two listings. It must still be counted.
				if i == 1 && later != "" {
					must(os.WriteFile(dir+later, nil, 0600))
				}
				names, err := v.ReadDir(p)
				if tree.calls != i+1 || l.budget.Usage().Opens != int64(i+1) {
					t.Fatal("wrapper or budget bypassed")
				}
				if mode == "budget" {
					if err != contract.ErrBudget || names != nil || l.Active() {
						t.Fatal("memory limit bypassed")
					}
					return
				}
				if i == 1 && mode == "changed" {
					if err == nil || !v.failed || v.reason != "path_changed" {
						t.Fatal("lost path change")
					}
					return
				}
				if i == 1 && mode == "truncated" {
					if !errors.Is(err, contract.ErrTooLarge) || v.skipped != 3 {
						t.Fatal("lost truncation")
					}
				} else {
					must(err)
				}
				if !slices.Equal(names, []string{"ok.service"}) || !v.listed[p+"/ok.service"] {
					t.Fatal("changed allowed entries")
				}
			}
			filtered, invalid := 1, 1
			switch mode {
			case "unknown", "truncated":
				filtered, invalid = 2, 2
			case "cached":
				filtered = 2
			case "multiple":
				filtered, invalid = 2, 3
			}
			if v.filteredUnits != filtered || v.invalid != invalid {
				t.Fatalf("filtered=%d invalid=%d, want %d and %d", v.filteredUnits, v.invalid, filtered, invalid)
			}
		})
	}
}

type probeFailure struct {
	programRoot
	err error
}

func (f probeFailure) Open(p string) (io.ReadCloser, error) {
	if p == "/bin/bad" && f.err != nil {
		return nil, f.err
	}
	return f.programRoot.Open(p)
}

func TestProgramProbeFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status string
		reason string
	}{
		{"unknown", errors.New("unknown"), "unreadable", ""},
		{"unreadable", fsaccess.ErrUnreadable, "unreadable", ""},
		{"hardlink", fsaccess.ErrHardlink, "unreadable", ""},
		{"intermediate", errors.Join(fsaccess.ErrNotRegular, fsaccess.ErrNotDirectory), "unreadable", ""},
		{"wrapped", errors.Join(fsaccess.ErrDenied), "unreadable", ""},
		{"listed", errors.Join(fsaccess.ErrListedLink, fsaccess.ErrLinks), "unreadable", ""},
		{"combined", errors.Join(contract.ErrNotExist, fsaccess.ErrNotRegular), "unreadable", ""},
		{"descriptors", fsaccess.ErrDescriptors, "unreadable", "descriptor_limit"},
		{"path", errors.Join(fsaccess.ErrDenied, fsaccess.ErrChanged), "stale", "path_changed"},
		{"mount", errors.Join(contract.ErrMasked, fsaccess.ErrMountChanged), "unreadable", "mount_changed"},
		{"file-close", nil, "stale", "close_failed"},
		{"root-close", nil, "stale", "close_failed"},
		{"budget", nil, "truncated", ""},
		{"nonempty", fsaccess.ErrLinks, "unreadable", ""},
		{"fixed", fsaccess.ErrNotRegular, "unreadable", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fixture(t, config.Config{})
			f := probeFailure{err: tc.err}
			var limits contract.Limits
			switch tc.name {
			case "budget":
				r.budget.usage.Opens = 1<<63 - 2
			case "file-close":
				f.fileErr = fsaccess.ErrDenied
			case "root-close":
				f.closeErr = fsaccess.ErrLinks
			case "nonempty":
				limits.Memory = 1
			}
			r.open = func(Place, *view) (root, error) { return f, nil }
			spec := programs.Slot()
			spec.Files = append(spec.Files, "/bin/bad")
			read := func(in contract.Input) contract.Result {
				_ = in.Files.WithFile("/bin/bad", limits, func(contract.File) error { return nil })
				return contract.Result{Status: "partial", Skipped: 1}
			}
			spec.Find = func(in contract.Input) ([]Program, contract.Result) {
				list, _ := findOne(in)
				return list, read(in)
			}
			if tc.name == "fixed" {
				spec.Read = read
				got := r.runOne(t.Context(), host, spec, r.timeout, nil)
				if got.Status != tc.status {
					t.Fatal(got.Status)
				}
				return
			}
			list, got := r.findPrograms(t.Context(), host, spec)
			if len(list) != 0 || got.Status != tc.status || got.reason != tc.reason {
				t.Fatal(len(list), got.Status, got.reason)
			}
		})
	}
}

type filteredListing struct{ fakeRoot }

func (filteredListing) ReadDir(string) ([]string, error) {
	return []string{"shadow.service", "credentials.service.d", "shadow.socket", "ok.service"}, nil
}

func TestProgramFilterScope(t *testing.T) {
	r := fixture(t, config.Config{})
	r.open = func(Place, *view) (root, error) { return filteredListing{}, nil }
	spec := programs.Slot()
	spec.Dirs = append(spec.Dirs, "/run/systemd/system")
	spec.Find = func(in contract.Input) ([]Program, contract.Result) {
		for _, dir := range spec.Dirs {
			names, err := in.Files.ReadDir(dir)
			if err != nil || !slices.Equal(names, []string{"ok.service"}) {
				t.Error("wrong listing")
			}
			for _, name := range names[:cap(names)] {
				if dir != "/run/systemd/system" && fsaccess.DeniedName(name, true) {
					t.Error("filtered name retained")
				}
			}
		}
		return nil, contract.Result{Status: "truncated", Skipped: 1}
	}
	_, got := r.findPrograms(t.Context(), host, spec)
	if got.Status != "truncated" || got.Skipped != 9 {
		t.Fatal(got.Status, got.Skipped)
	}
}
