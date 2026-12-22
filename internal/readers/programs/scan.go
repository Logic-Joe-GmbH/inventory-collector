package programs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cargo"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func installPlace(in contract.Input, resolved string) string {
	if in.Slot != identity.Host {
		return "container"
	}
	for _, home := range in.Homes {
		if home != "" && home != "/" && strings.HasPrefix(resolved, home+"/") {
			return "person"
		}
	}
	switch {
	case strings.HasPrefix(resolved, "/home/"), strings.HasPrefix(resolved, "/root/"), strings.HasPrefix(resolved, "/var/home/"):
		return "person"
	case strings.HasPrefix(resolved, "/tmp/"), strings.HasPrefix(resolved, "/var/tmp/"), strings.HasPrefix(resolved, "/usr/tmp/"), strings.HasPrefix(resolved, "/dev/shm/"):
		return "tmp"
	case strings.HasPrefix(resolved, "/usr/local/"):
		return "local"
	case strings.HasPrefix(resolved, "/opt/"):
		return "opt"
	default:
		return "system"
	}
}

// Reopen before asking about ownership. Keep all spellings for the registry.
// An alias may suppress a label, never restore it. No content is read here.
func read(in contract.Input) contract.Result {
	out := contract.Result{Status: "read"}
	seen := map[[2]uint64]int{}
	for i, p := range in.Programs {
		if i >= maxPrograms || !in.Budget.Active() || !in.Budget.Reserve(4096) {
			gap(&out, "truncated", len(in.Programs)-i)
			break
		}
		ok := false
		// Find already verified every hop. Reopen the exact resolved path:
		// the broader permission to follow intermediate aliases has expired.
		err := in.Files.WithFile(p.Resolved, contract.Limits{}, func(f contract.File) error {
			meta := f.Info()
			ok = p.Inode != 0 && meta.Dev == p.Device && meta.Ino == p.Inode && f.Resolved() == p.Resolved
			return nil
		})
		if err != nil {
			failed(&out, err)
			continue
		}
		name, err := in.Names.Local(identity.Program, in.Slot, p.Resolved, identity.Verified, p.Path)
		if !ok || err != nil || string(name.Key) != p.Key {
			gap(&out, "partial", 1)
			continue
		}
		id := [2]uint64{p.Device, p.Inode}
		if idx, exists := seen[id]; exists {
			c := &out.Unproven[idx]
			last := len(c.Paths) - 1
			if c.Paths[last] != p.Resolved {
				gap(&out, "partial", 1)
				continue
			}
			c.Paths[last] = p.Path
			c.Paths = append(c.Paths, p.Resolved)
			if name.Label == "" {
				c.Component.Name = "program"
			}
			continue
		}
		instance, err := in.Names.Instance("programs", in.Slot, p.Resolved)
		if err != nil {
			gap(&out, "partial", 1)
			continue
		}
		if name.Label == "" {
			name.Label = "program"
		}
		seen[id] = len(out.Unproven)
		out.Unproven = append(out.Unproven, contract.UnprovenComponent{
			Paths: []string{p.Path, p.Resolved}, Device: p.Device, Inode: p.Inode,
			Component: contract.Component{
				Type: "application", BOMRef: "programs/" + string(instance), Name: name.Label,
				Properties: []contract.Property{
					{Name: "secmon:instance-key", Value: string(instance)},
					{Name: "secmon:install-place", Value: installPlace(in, p.Resolved)},
				},
			},
		})
	}
	return out
}

// Finalize is called only with the registry's survivors. Never retain a digest
// between opens: the view does not expose ctime. The registry and read collapse
// aliases in this slot before the first byte is hashed.
func finalize(in contract.Input, selected []contract.UnprovenComponent) contract.Result {
	out := contract.Result{Status: "read"}
	for i, c := range selected {
		if i >= maxPrograms || !in.Budget.Active() || !in.Budget.Reserve(2048) {
			gap(&out, "truncated", len(selected)-i)
			break
		}
		if len(c.Paths) < 2 || c.Inode == 0 {
			gap(&out, "partial", 1)
			continue
		}
		inspect(in, c, &out)
	}
	return out
}

func inspect(in contract.Input, c contract.UnprovenComponent, out *contract.Result) {
	resolved := c.Paths[len(c.Paths)-1]
	instance, err := in.Names.Instance("programs", in.Slot, resolved)
	if err != nil || c.Component.BOMRef != "programs/"+string(instance) {
		gap(out, "partial", 1)
		return
	}
	var parsed contract.Result
	var size int64
	var digest string
	var failure error
	// Keep the checked handle alive across both passes. Cargo reads only
	// bounded ELF metadata, charged to the general budget. A separate open
	// reserves the complete checksum size or returns ErrBudget before reading.
	err = in.Files.WithFile(resolved, contract.Limits{Read: 4 << 20, Memory: 64 << 10}, func(f contract.File) error {
		info := f.Info()
		size = info.Size
		if info.Dev != c.Device || info.Ino != c.Inode || f.Resolved() != resolved ||
			!info.Mode.IsRegular() || info.Nlink > 1 || info.Mode&0111 == 0 || size <= 0 {
			failure = contract.ErrUnreadable
			return nil
		}
		if size > maxProgram {
			failure = contract.ErrTooLarge
			return nil
		}
		parsed = cargo.Parse(in, f, instance, installPlace(in, resolved))
		if !in.Budget.Active() || size > contract.ChecksumRemaining(in.Budget) {
			return nil
		}
		limits := contract.Limits{Read: size, Memory: 128 << 10, Checksum: true}
		hashErr := in.Files.WithFile(resolved, limits, func(file contract.File) error {
			if file.Info() != info || file.Resolved() != resolved {
				failure = contract.ErrUnreadable
				return nil
			}
			digest, failure = checksum(in.Budget, file, size)
			return nil
		})
		if hashErr != nil {
			digest = ""
			if !errors.Is(hashErr, contract.ErrBudget) {
				failure = hashErr
			}
		}
		return nil
	})
	if err != nil {
		failed(out, err)
		return
	}
	if failure != nil {
		failed(out, failure)
		return
	}
	if parsed.Status == "truncated" {
		gap(out, "truncated", parsed.Skipped)
	} else if parsed.Status != "read" && parsed.Status != "absent" {
		gap(out, "partial", parsed.Skipped)
	}
	component := c.Component
	component.Components = parsed.Components
	component.Properties = append(component.Properties, contract.Property{Name: "secmon:program-size", Value: strconv.FormatInt(size, 10)})
	if digest == "" {
		gap(out, "truncated", 1)
	} else {
		component.Hashes = []contract.Hash{{Alg: "SHA-256", Content: digest}}
	}
	out.Components = append(out.Components, component)
}

func checksum(budget contract.Meter, file contract.File, size int64) (string, error) {
	h := sha256.New()
	buf := make([]byte, 64<<10)
	for size > 0 {
		if !budget.Active() {
			return "", contract.ErrBudget
		}
		block := buf[:min(int64(len(buf)), size)]
		if _, err := io.ReadFull(file, block); err != nil {
			return "", err
		}
		h.Write(block)
		size -= int64(len(block))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
