package programs

import (
	"errors"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	maxUnits    = 4096
	maxPrograms = 2000
	maxProgram  = 512 << 20
)

func gap(out *contract.Result, status string, n int) {
	out.Skipped += max(n, 1)
	if status == "truncated" || out.Status != "truncated" && (out.Status == "read" || status == "partial") {
		out.Status = status
	}
}

func failed(out *contract.Result, err error) {
	if errors.Is(err, contract.ErrMasked) {
		return
	}
	if errors.Is(err, contract.ErrBudget) || errors.Is(err, contract.ErrTooLarge) {
		gap(out, "truncated", 1)
	} else {
		gap(out, "partial", 1)
	}
}

// Never infer identity from a basename, spelling or missing metadata.
type identities map[[2]uint64]bool

func (seen identities) duplicate(dev, ino uint64) bool {
	if dev == 0 || ino == 0 {
		return false
	}
	id := [2]uint64{dev, ino}
	if seen[id] {
		return true
	}
	seen[id] = true
	return false
}

// Find runs before either consumer. Locations are root-relative, never host
// paths. Search order determines which unit shadows a lower-priority name.
func Find(in contract.Input) ([]contract.Program, contract.Result) {
	out := contract.Result{Status: "read"}
	var units []string
	seen := map[string]bool{}
	drop := map[string]bool{}
	dropDirs := identities{}
	dropChecks := 0
	listed := false
	for _, dir := range Slot().Dirs {
		if !in.Budget.Active() {
			return nil, contract.Result{Status: "truncated", Skipped: 1}
		}
		names, err := in.Files.ReadDir(dir)
		if errors.Is(err, contract.ErrNotExist) || errors.Is(err, contract.ErrMasked) {
			continue
		}
		if err != nil {
			failed(&out, err)
			if out.Status != "truncated" {
				return nil, contract.Result{Status: "unreadable", Skipped: out.Skipped}
			}
			// A missing higher-priority entry could shadow any vendor unit.
			return nil, out
		}
		listed = true
		for i, name := range names {
			if !in.Budget.Active() {
				return nil, contract.Result{Status: "truncated", Skipped: out.Skipped + len(names) - i}
			}
			if !strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, ".service.d") && name != "service.d" {
				continue
			}
			if len(name) > 255 || strings.ContainsAny(name, "/\x00") {
				gap(&out, "partial", 1)
				continue
			}
			if !in.Budget.Reserve(512) {
				return nil, contract.Result{Status: "truncated", Skipped: out.Skipped + len(names) - i}
			}
			if base, ok := strings.CutSuffix(name, ".d"); ok {
				// Every alias shadows its own base, even when the gap was
				// already counted under a different name.
				drop[base] = true
				if dropChecks >= maxUnits {
					gap(&out, "truncated", 1)
					continue
				}
				dropChecks++
				info, err := in.Files.Stat(dir + "/" + name)
				if errors.Is(err, contract.ErrBudget) || errors.Is(err, contract.ErrTooLarge) {
					gap(&out, "truncated", 1)
					continue
				}
				if err == nil && info.IsDir && dropDirs.duplicate(info.Dev, info.Ino) {
					continue
				}
				gap(&out, "partial", 1)
				continue
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			if len(units) >= maxUnits {
				gap(&out, "truncated", 1)
				continue
			}
			units = append(units, dir+"/"+name)
		}
	}
	if !listed {
		return nil, contract.Result{Status: "absent"}
	}

	var programs []contract.Program
	readUnits := map[[2]uint64]bool{}
	rejected := identities{}
	paths := map[string]bool{}
	for i, file := range units {
		if !in.Budget.Active() {
			gap(&out, "truncated", len(units)-i)
			break
		}
		name := file[strings.LastIndexByte(file, '/')+1:]
		if overridden(name, drop) {
			continue
		}
		var p, status string
		var id [2]uint64
		err := in.Files.WithFile(file, contract.Limits{Read: maxUnit, Memory: 3 * maxUnit}, func(f contract.File) error {
			info := f.Info()
			id = [2]uint64{info.Dev, info.Ino}
			if info.Ino == 0 || readUnits[id] {
				return nil
			}
			if info.Size > maxUnit {
				status = "truncated"
				return nil
			}
			data, err := contract.ReadAll(f, maxUnit)
			if err == nil {
				p, status = unit(string(data), in.Budget)
			}
			return err
		})
		if err != nil {
			failed(&out, err)
			continue
		}
		if id[1] == 0 {
			gap(&out, "partial", 1)
			continue
		}
		if readUnits[id] {
			continue
		}
		readUnits[id] = true
		if status != "read" {
			gap(&out, status, 1)
			continue
		}
		if paths[p] {
			continue
		}
		if !in.Budget.Reserve(2*maxPath + 1024) {
			gap(&out, "truncated", len(units)-i)
			break
		}
		paths[p] = true
		if len(programs) >= maxPrograms {
			gap(&out, "truncated", 1)
			continue
		}
		program, err := resolve(in, p)
		if err != nil {
			if !rejected.duplicate(program.Device, program.Inode) {
				failed(&out, err)
			} else if errors.Is(err, contract.ErrTooLarge) {
				out.Status = "truncated"
			}
			continue
		}
		programs = append(programs, program)
	}
	if len(programs) > 0 && out.Status == "unsupported" {
		out.Status = "partial"
	}
	return programs, out
}

// No drop-in contents are read. Do not infer an
// executable from a base file that the drop-in could override.
func overridden(name string, drop map[string]bool) bool {
	if drop["service"] || drop[name] {
		return true
	}
	if base, _, ok := strings.Cut(name, "@"); ok && drop[base+"@.service"] {
		return true
	}
	for i := range name {
		if name[i] == '-' && drop[name[:i+1]+".service"] {
			return true
		}
	}
	return false
}

func resolve(in contract.Input, p string) (contract.Program, error) {
	var program contract.Program
	var failure error
	err := in.Files.WithFile(p, contract.Limits{}, func(f contract.File) error {
		info := f.Info()
		// Keep identity for metadata rejections only after a clean close.
		program.Device, program.Inode = info.Dev, info.Ino
		if info.Size > maxProgram {
			failure = contract.ErrTooLarge
			return nil
		}
		if info.Ino == 0 || !info.Mode.IsRegular() || info.Nlink > 1 || info.Mode&0111 == 0 || info.Size <= 0 ||
			executable(f.Resolved()) != f.Resolved() || f.Resolved() == "" {
			failure = contract.ErrUnreadable
			return nil
		}
		key, err := in.Names.Local(identity.Program, in.Slot, f.Resolved(), identity.Verified, p)
		if err != nil {
			failure = contract.ErrUnreadable
			return nil
		}
		program.Path, program.Resolved, program.Key = p, f.Resolved(), string(key.Key)
		return nil
	})
	if err != nil {
		return contract.Program{}, err
	}
	return program, failure
}
