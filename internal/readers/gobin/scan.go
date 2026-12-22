package gobin

import (
	"errors"
	"path"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func read(in contract.Input) contract.Result {
	out := contract.Result{Status: "read"}
	seen := map[[2]uint64]bool{}
	gap := func(err error) {
		if errors.Is(err, contract.ErrMasked) || errors.Is(err, contract.ErrNotExist) {
			return
		}
		out.Skipped++
		if errors.Is(err, contract.ErrTooLarge) || errors.Is(err, contract.ErrBudget) {
			out.Status = "truncated"
		} else if out.Status != "truncated" {
			out.Status = "partial"
		}
	}
	probe := func(p string) {
		if !in.Budget.Active() {
			return
		}
		var pending contract.UnprovenComponent
		var parsed contract.Result
		limits := contract.Limits{Read: maxReads, Memory: 64 << 10}
		err := in.Files.WithFile(p, limits, func(file contract.File) error {
			meta := file.Info()
			id := [2]uint64{meta.Dev, meta.Ino}
			if seen[id] {
				return nil
			}
			if meta.Ino == 0 {
				return contract.ErrUnreadable
			}
			if !in.Budget.Reserve(80) {
				return contract.ErrBudget
			}
			seen[id] = true
			resolved := file.Resolved()
			instance, err := in.Names.Instance("go_binaries", in.Slot, resolved)
			if err != nil {
				return contract.ErrUnreadable
			}
			pending.Device, pending.Inode = meta.Dev, meta.Ino
			pending.Paths = []string{p, resolved}
			place := in.InstallPlace(resolved)
			parsed = Parse(in, file, instance, place)
			// Ownership is resolved once per inode. Keep all module refs
			// under the same opaque program without using a local label.
			if len(parsed.Components) > 0 {
				pending.Component = contract.Component{
					Type: "application", Name: "private", BOMRef: "go_binaries/" + string(instance),
					Components: parsed.Components,
					Properties: []contract.Property{
						{Name: "secmon:instance-key", Value: string(instance)},
						{Name: "secmon:install-place", Value: place},
					},
				}
			}
			return nil
		})
		if err != nil {
			gap(err)
			return
		}
		if parsed.Status == "" || parsed.Status == "absent" {
			return
		}
		out.Skipped += parsed.Skipped
		if parsed.Status == "truncated" {
			out.Status = "truncated"
		} else if parsed.Status != "read" && out.Status != "truncated" {
			out.Status = "partial"
		}
		if len(parsed.Components) > 0 {
			out.Unproven = append(out.Unproven, pending)
			out.Owners = append(out.Owners, contract.Ownership{Device: pending.Device, Inode: pending.Inode})
		}
	}
	list := func(dir string) []string {
		names, err := in.Files.ReadDir(dir)
		if err != nil && !errors.Is(err, contract.ErrNotExist) {
			gap(err)
		}
		return names
	}
	bin := func(dir string) {
		for _, name := range list(dir) {
			if !in.Budget.Active() {
				return
			}
			probe(path.Join(dir, name))
		}
	}
	bin("/usr/local/bin")
	for _, prefix := range list("/opt") {
		if !in.Budget.Active() {
			break
		}
		bin(path.Join("/opt", prefix, "bin"))
	}
	for _, program := range in.Programs {
		if !in.Budget.Active() {
			break
		}
		probe(program.Path)
	}
	if !in.Budget.Active() {
		return contract.Result{Status: "truncated", Skipped: 1}
	}
	return out
}
