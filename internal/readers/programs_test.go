package readers

import (
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type programRoot struct {
	fakeRoot
	grown bool
}

type executable struct{ fakeFile }

func (executable) Info() fsaccess.Info { return fsaccess.Info{Dev: 1, Ino: 9, Size: 4, Mode: 0755} }
func (executable) Resolved() string    { return "/usr/bin/probe" }

func (f programRoot) Stat(p string) (fsaccess.Info, error) {
	if p == "/bin" || p == "/usr/bin" {
		return fsaccess.Info{}, contract.ErrNotExist
	}
	info := executable{}.Info()
	if f.grown {
		info.Size++
	}
	return info, nil
}

func (f programRoot) Open(string) (io.ReadCloser, error) {
	return executable{fakeFile{strings.NewReader("abcd"), f.fileErr}}, nil
}

func findOne(in contract.Input) ([]Program, contract.Result) {
	var program Program
	err := in.Files.WithFile("/bin/probe", contract.Limits{}, func(file contract.File) error {
		info := file.Info()
		program = Program{Key: "demo", Path: "-@:+!!/bin/probe", Resolved: file.Resolved(), Device: info.Dev, Inode: info.Ino}
		return nil
	})
	if err != nil {
		return nil, contract.Result{Status: "unreadable"}
	}
	return []Program{program}, contract.Result{Status: "read"}
}

type changedChecksumRoot struct {
	programRoot
	change string
}

func (r changedChecksumRoot) Stat(string) (fsaccess.Info, error) {
	info := executable{}.Info()
	switch r.change {
	case "device":
		info.Dev++
	case "inode":
		info.Ino++
	case "size":
		info.Size--
	}
	return info, nil
}

func TestChecksumIdentityAfterRead(t *testing.T) {
	for _, change := range []string{"device", "inode", "size"} {
		reads := 0
		r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
			_ = in.Files.WithFile("/file", contract.Limits{Read: 4, Checksum: true}, func(f contract.File) error {
				var data [4]byte
				_, err := io.ReadFull(f, data[:])
				if err == nil {
					reads++
				}
				return err
			})
			return contract.Result{Status: "read", Components: []contract.Component{candidate("demo").Component}}
		})
		r.open = func(Place, *view) (root, error) { return changedChecksumRoot{change: change}, nil }
		got := r.Run(t.Context(), host)[0]
		if got.Status != "stale" || reads != 2 || len(got.Components) != 0 || got.AccessReason != "path_changed" {
			t.Fatal(change, reads, got.Status)
		}
	}
}

func TestProgramPhases(t *testing.T) {
	for _, mode := range []string{"normal", "owned", "recognized", "exhausted", "small", "growth", "panic", "failed close", "only go", "disabled", "many", "final panic"} {
		var cfg config.Config
		if mode == "only go" {
			cfg.Collect = []string{"runtimes"}
		}
		if mode == "disabled" {
			cfg.Collect = []string{}
		}
		r := fixture(t, cfg)
		var sequence []string
		roots, hashes := 0, 0
		r.open = func(p Place, v *view) (root, error) {
			roots++
			root := programRoot{grown: mode == "growth"}
			if mode == "failed close" && roots == 1 {
				root.closeErr = fsaccess.ErrDescriptors
			}
			return root, nil
		}
		if mode == "small" || mode == "exhausted" {
			r.budget.usage.Checksums = MaxChecksums
			if mode == "small" {
				r.budget.usage.Checksums -= 3
			}
			r.budget.usage.Bytes = r.budget.usage.Checksums
		}
		apt := contract.Spec{Family: "apt", Group: "packages", Kind: "package_database", Files: []string{"/file"}}
		apt.Read = func(in contract.Input) contract.Result {
			sequence = append(sequence, "apt")
			return success(in)
		}
		apt.Owned = func(in contract.Input, paths []string) ([]string, error) {
			sequence = append(sequence, "owned")
			success(in)
			if !slices.Equal(paths, []string{"/bin/probe", "/usr/bin/probe"}) {
				panic("missing program spelling")
			}
			if mode == "owned" {
				return paths[:1], nil
			}
			return nil, nil
		}
		goReader := contract.Spec{Family: "gobin", Group: "runtimes", Files: []string{"/file", "@program"}}
		goReader.Read = func(in contract.Input) contract.Result {
			sequence = append(sequence, "go")
			res := success(in)
			if mode == "recognized" {
				res.Owners = []contract.Ownership{{Device: 1, Inode: 9}}
			}
			if mode == "panic" || mode == "failed close" {
				if len(in.Programs) != 0 {
					panic("provisional programs leaked")
				}
			} else if len(in.Programs) == 0 || in.Programs[0].Path != "/bin/probe" || mode == "many" && len(in.Programs) != 2000 {
				panic("discovery")
			}
			return res
		}
		programs := contract.Spec{Family: "programs", Group: "programs", Files: []string{"/file", "@program"}}
		programs.Find = func(in contract.Input) ([]Program, contract.Result) {
			sequence = append(sequence, "find")
			if mode == "panic" {
				panic("qzmark")
			}
			list, result := findOne(in)
			if mode == "many" {
				list = append(slices.Repeat(list, 2002), Program{Path: "%i"}, Program{Path: "relative"})
			}
			return list, result
		}
		programs.Read = func(in contract.Input) contract.Result {
			sequence = append(sequence, "read")
			res := success(in)
			if len(in.Programs) > 0 {
				prog := in.Programs[0]
				before := contract.ChecksumRemaining(in.Budget)
				err := in.Files.WithFile(prog.Path, contract.Limits{Read: 4}, func(f contract.File) error {
					_, err := f.Read(make([]byte, 1))
					return err
				})
				if err != nil || before != contract.ChecksumRemaining(in.Budget) {
					panic("program metadata billed as a checksum")
				}
				res.Unproven = []contract.UnprovenComponent{candidate("demo", prog.Path, prog.Resolved)}
			}
			return res
		}
		programs.Finalize = func(in contract.Input, entries []contract.UnprovenComponent) contract.Result {
			sequence = append(sequence, "finalize")
			if mode == "final panic" || len(entries) != 1 {
				panic("finalize")
			}
			// Finalize verifies the executable before its optional checksum.
			success(in)
			before := contract.ChecksumRemaining(in.Budget)
			err := in.Files.WithFile("/usr/bin/probe", contract.Limits{Read: 8, Checksum: true}, func(f contract.File) error {
				hashes++
				if contract.ChecksumRemaining(in.Budget) != before-4 {
					panic("not reserved before callback")
				}
				_, err := io.Copy(io.Discard, f)
				return err
			})
			if mode == "exhausted" || mode == "small" {
				if !errors.Is(err, contract.ErrBudget) || !in.Budget.Active() || contract.ChecksumRemaining(in.Budget) != before {
					panic("checksum exhausted the search")
				}
			} else if mode == "growth" && !errors.Is(err, contract.ErrTooLarge) || mode != "growth" && err != nil {
				panic("checksum result")
			}
			return contract.Result{Status: "read", Components: []contract.Component{entries[0].Component}}
		}
		r.slots = []contract.Spec{apt, goReader, programs}
		got := r.Run(t.Context(), host)
		g, p := got[1], got[2]
		if mode == "disabled" {
			if !slices.Equal(sequence, []string{"apt"}) || g.Status != "not_collected" || p.Status != "not_collected" {
				t.Fatal(mode, sequence, got)
			}
			continue
		}
		if sequence[0] != "find" || roots != len(sequence) || g.Status == "invalid" {
			t.Fatal(mode, sequence, roots, got)
		}
		switch mode {
		case "panic", "failed close":
			if g.Status != "partial" || p.Status != "partial" || p.Skipped != 1 || hashes != 0 {
				t.Fatal(mode, got)
			}
		case "owned", "recognized", "only go":
			if slices.Contains(sequence, "finalize") || len(p.Components) != 0 || g.Status != "read" {
				t.Fatal(mode, sequence, got)
			}
		case "small", "exhausted", "growth", "many":
			if p.Status != "truncated" || len(p.Components) != 1 || p.Skipped == 0 || mode == "many" && (g.Skipped != 4 || p.Skipped != 4) ||
				(mode == "exhausted" || mode == "small") && hashes != 0 {
				t.Fatal(mode, sequence, got)
			}
		case "final panic":
			if p.Status != "partial" || p.Skipped != 1 || len(p.Components) != 0 {
				t.Fatal(mode, got)
			}
		default:
			if p.Status != "read" || hashes != 1 || len(p.Components) != 1 || r.budget.ChecksumRemaining() != MaxChecksums-4 ||
				!slices.Equal(sequence, []string{"find", "apt", "go", "read", "owned", "finalize"}) {
				t.Fatal(mode, sequence, got)
			}
		}
	}
}

func TestFindRealLink(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/executable", []byte("demo"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("executable", dir+"/alias"); err != nil {
		t.Fatal(err)
	}
	r := fixture(t, config.Config{})
	r.open = openRoot
	spec := contract.Spec{Family: "programs", Group: "programs", Files: []string{"@program"}}
	spec.Find = func(in contract.Input) ([]Program, contract.Result) {
		prog := Program{Path: dir + "/alias", Key: "demo"}
		err := in.Files.WithFile(prog.Path, contract.Limits{}, func(file contract.File) error {
			prog.Resolved, prog.Device, prog.Inode = file.Resolved(), file.Info().Dev, file.Info().Ino
			return nil
		})
		if err != nil {
			panic(err)
		}
		return []Program{prog}, contract.Result{Status: "read"}
	}
	spec.Read = func(in contract.Input) contract.Result {
		if len(in.Programs) != 1 || in.Programs[0].Resolved != dir+"/executable" {
			panic("missing verified program")
		}
		err := in.Files.WithFile(in.Programs[0].Path, contract.Limits{Read: 4, Memory: 4}, func(file contract.File) error {
			b, err := contract.ReadAll(file, 4)
			if err != nil || string(b) != "demo" {
				panic("unreadable program")
			}
			return nil
		})
		if err != nil {
			panic(err)
		}
		return contract.Result{Status: "read"}
	}
	r.slots = []contract.Spec{spec}
	p := host
	p.LocalOverlay = func(m fsaccess.Mount) bool { return m.Point == "/" }
	got := r.Run(t.Context(), p)[0]
	if got.Status != "read" || r.budget.Usage().Bytes != 4 || r.budget.Usage().Opens != 2 {
		t.Fatal(got)
	}
}

func TestFindPermissionEndsBeforeRead(t *testing.T) {
	for _, probe := range []string{"outside", "bytes", "bait", "attempt"} {
		r := fixture(t, config.Config{})
		r.open = func(Place, *view) (root, error) { return programRoot{}, nil }
		var got error
		check := func(in contract.Input) {
			p := "/bin/probe"
			limits := contract.Limits{}
			if probe == "bytes" {
				limits.Read = 1
			}
			if probe == "bait" {
				p = "/bin/.env"
			}
			got = in.Files.WithFile(p, limits, func(file contract.File) error {
				_, err := file.Read(make([]byte, 1))
				return err
			})
		}
		spec := contract.Spec{Family: "programs", Group: "programs", Read: func(in contract.Input) contract.Result {
			if probe == "outside" {
				check(in)
			}
			return contract.Result{Status: "read"}
		}}
		spec.Find = func(in contract.Input) ([]Program, contract.Result) {
			if probe != "outside" {
				check(in)
			}
			return nil, contract.Result{Status: "read"}
		}
		r.slots = []contract.Spec{spec}
		r.Run(t.Context(), host)
		if got == nil || probe != "attempt" && !errors.Is(got, contract.ErrDenied) || r.budget.Usage().Bytes != 0 {
			t.Fatal(probe, got)
		}
	}
}

func TestBasicMeterHasNoChecksumBudget(t *testing.T) {
	var basic struct{ contract.Meter }
	if contract.ChecksumRemaining(basic) != 0 {
		t.Fatal("unexpected checksum capacity")
	}
}
