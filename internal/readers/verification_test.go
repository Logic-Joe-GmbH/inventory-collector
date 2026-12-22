package readers

import (
	"bytes"
	"errors"
	"io"
	"os"
	"slices"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// A result including partial counters must never survive failed final
// verification. A fresh root and a new reader invocation are both required.
func TestPathRetrySharesBudget(t *testing.T) {
	for _, place := range []Place{host, {Slot: stringsSlot(), PID: 2}} {
		for _, fail := range []string{"open", "file", "root", "twice"} {
			calls, roots := 0, 0
			r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
				calls++
				result := consume(false)(in)
				if calls == 1 && fail != "open" {
					result.Status, result.Skipped = "partial", 7
					result.Components[0].Name = "qzmark"
					result.Owners = []contract.Ownership{{Inode: 3}}
				}
				return result
			}, success)
			r.open = func(p Place, v *view) (root, error) {
				if p.Slot != place.Slot {
					panic("wrong place")
				}
				roots++
				if v.spec.Family == "osrelease" && (roots == 1 || fail == "twice") {
					switch fail {
					case "open":
						return nil, fsaccess.ErrChanged
					case "file":
						return fakeRoot{fileErr: fsaccess.ErrChanged}, nil
					default:
						return fakeRoot{closeErr: fsaccess.ErrChanged}, nil
					}
				}
				return fakeRoot{}, nil
			}
			got := r.Run(t.Context(), place)
			first := got[0]
			if roots != 3 || got[1].Status != "read" || first.Skipped != 0 || len(first.Owners) != 0 {
				t.Fatalf("%s: roots %d, targets %+v", fail, roots, got)
			}
			if fail == "twice" {
				if first.Status != "stale" || first.AccessReason != "path_changed" || len(first.Components) != 0 {
					t.Fatal(first)
				}
			} else if first.Status != "read" || first.AccessReason != "" || len(first.Components) != 1 || first.Components[0].Name != "demo" {
				t.Fatal(first)
			}
			used := r.budget.Usage()
			want := int64(2)
			if fail == "open" {
				want = 1
			}
			if used.Opens != want+1 || used.Bytes != 4*want || int64(calls) != want || used.Containers > 1 {
				t.Fatalf("%s: %d calls, %+v", fail, calls, used)
			}
			resumed, err := Resume(used)
			if err != nil || resumed.Usage().Opens != want+1 {
				t.Fatal("opening count lost between attempts")
			}
		}
	}
}

func TestNoRetryForMountOrDescriptors(t *testing.T) {
	for err, reason := range map[error]string{
		fsaccess.ErrMountChanged: "mount_changed",
		fsaccess.ErrDescriptors:  "descriptor_limit",
	} {
		for _, f := range []fakeRoot{{fileErr: err}, {closeErr: err}, {fileErr: fsaccess.ErrChanged, closeErr: err}} {
			roots := 0
			r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
				result := consume(false)(in)
				result.Skipped, result.Status = 41, "partial"
				return result
			}, success)
			r.open = func(Place, *view) (root, error) {
				roots++
				if roots == 1 {
					return f, nil
				}
				return fakeRoot{}, nil
			}
			got := r.Run(t.Context(), host)
			if roots != 2 || got[0].AccessReason != reason || got[0].Status != "unreadable" ||
				got[0].Skipped != 0 || len(got[0].Components) != 0 || got[1].Status != "read" {
				t.Fatalf("%s: %d, %+v", reason, roots, got)
			}
		}
	}
}

type countingRoot struct {
	fakeRoot
	invalid uint64
}

func (r *countingRoot) Stats() fsaccess.Stats {
	return fsaccess.Stats{InvalidNames: r.invalid}
}

func (r *countingRoot) ReadDir(p string) ([]string, error) {
	r.invalid += 2
	return r.fakeRoot.ReadDir(p)
}

func TestDirectoryStatsDelta(t *testing.T) {
	for _, lost := range []int{0, 3} {
		r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
			_, _ = in.Files.Stat("/file")
			_, _ = in.Files.ReadDir("/dir")
			return contract.Result{Status: "partial", Skipped: 1}
		}, success)
		r.open = func(Place, *view) (root, error) {
			f := &countingRoot{invalid: 8}
			if lost > 0 {
				f.dirErr = &fsaccess.Truncated{Count: lost}
			}
			return f, nil
		}
		got := r.Run(t.Context(), host)
		if got[0].Status != "truncated" || got[0].Skipped != 2+max(1, lost) || got[1].Status != "read" || r.budget.Usage().Opens != 3 {
			t.Fatal(got)
		}
	}
}

type orderingRoot struct {
	fakeRoot
	order *[]string
}

func (r orderingRoot) Open(p string) (io.ReadCloser, error) {
	*r.order = append(*r.order, p)
	return r.fakeRoot.Open(p)
}

func TestBulkAfterPrimary(t *testing.T) {
	r := fixture(t, config.Config{})
	var order []string
	r.open = func(Place, *view) (root, error) { return orderingRoot{order: &order}, nil }
	files := []string{
		"/var/lib/dpkg/status", "/srv/site/composer.lock", "/srv/site/poetry.lock",
		"/srv/site/venv/lib/python3.12/site-packages/demo.dist-info/METADATA",
		"/var/lib/dpkg/status.d/test", "/usr/lib/node_modules/demo/package.json",
	}
	read := func(indexes ...int) contract.Reader {
		return func(in contract.Input) contract.Result {
			for _, i := range indexes {
				_ = in.Files.WithFile(files[i], contract.Limits{Read: 4}, func(contract.File) error { return nil })
			}
			return contract.Result{Status: "read"}
		}
	}
	for i := range r.slots {
		s := &r.slots[i]
		s.Read, s.Find, s.Finalize = nil, nil, nil
		switch s.Family {
		case "apt":
			s.Read = read(0, 4)
		case "pypi":
			s.Read = read(2, 3)
		case "jslock":
			s.Read = read(1)
		case "tools":
			s.Read = read(5)
		}
	}
	got := r.Run(t.Context(), Place{Slot: identity.Host, Applications: []Application{{Key: "site", Dir: "/srv/site"}}})
	if !slices.Equal(order, files) || r.budget.Usage().Opens != 6 {
		t.Fatal(order, got)
	}
}

func TestNoRetryOnSpentBudget(t *testing.T) {
	r := fixture(t, config.Config{}, consume(false))
	r.budget.usage.Bytes = MaxBytes - 4
	roots := 0
	r.open = func(Place, *view) (root, error) {
		roots++
		return fakeRoot{closeErr: fsaccess.ErrChanged}, nil
	}
	got := r.Run(t.Context(), host)[0]
	if roots != 1 || got.Status != "truncated" || got.Skipped != 1 || len(got.Components) != 0 {
		t.Fatal(got)
	}
}

// Run only in the isolated Go image. This measures a depth-three path on
// real descriptors with 2000 additional kernel mounts, not a padded string.
func BenchmarkReaderOpen(b *testing.B) {
	table, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil || bytes.Count(table, []byte(" /mnt/n0r-")) != 2000 {
		b.Fatal("expected 2000 additional mounts")
	}
	cfg := config.Config{}
	names, err := cfg.Names(bytes.Repeat([]byte{7}, 32), nil)
	if err != nil {
		b.Fatal(err)
	}
	r, err := New(&cfg, names, NewBudget())
	if err != nil {
		b.Fatal(err)
	}
	r.slots = r.slots[:1]
	r.slots[0].Read = func(in contract.Input) contract.Result {
		for range b.N {
			err := in.Files.WithFile("/usr/lib/os-release", contract.Limits{Read: 65536}, func(file contract.File) error {
				n, err := io.Copy(io.Discard, file)
				if n == 0 {
					return errors.New("empty file")
				}
				return err
			})
			if err != nil {
				return contract.Result{Status: "unreadable"}
			}
		}
		return contract.Result{Status: "read"}
	}
	b.ResetTimer()
	got := r.Run(b.Context(), Place{Slot: identity.Host, LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" }})
	b.StopTimer()
	used := r.budget.Usage()
	if got[0].Status != "read" || used.Opens != int64(b.N) {
		b.Fatalf("failed measurement: %+v %+v", got, used)
	}
	b.ReportMetric(float64(used.Opens), "opens")
	b.ReportMetric(float64(bytes.Count(table, []byte{'\n'})), "mounts")
}
