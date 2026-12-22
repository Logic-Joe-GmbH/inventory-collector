package readers

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func validCandidate(c contract.UnprovenComponent, refs map[string]bool) bool {
	if c.Inode == 0 || len(c.Paths) == 0 || !validComponents([]contract.Component{c.Component}, refs, 0) {
		return false
	}
	for _, p := range c.Paths {
		if !path.IsAbs(p) || p == "/" || path.Clean(p) != p || strings.ContainsRune(p, 0) {
			return false
		}
	}
	return true
}

type fileID struct{ device, inode uint64 }

type componentID struct {
	fileID
	purl, name, version string
}

func key(c contract.UnprovenComponent) componentID {
	k := componentID{fileID: fileID{c.Device, c.Inode}, purl: c.Component.Purl}
	if k.purl == "" {
		k.name, k.version = c.Component.Name, c.Component.Version
	}
	return k
}

// ComponentCount also counts the children lost with an indivisible entry.
func ComponentCount(c contract.Component) int {
	count := 1
	for _, child := range c.Components {
		count += ComponentCount(child)
	}
	return count
}

func resolved(c contract.UnprovenComponent) string { return c.Paths[len(c.Paths)-1] }

func local(p string) bool { return strings.HasPrefix(p, "/usr/local/") }

// Verify merged directories against this root. Never infer a merged /usr
// merely from spelling. Do not expand the package reader's permissions.
func spellings(v *view, paths []string) map[string]string {
	spec := v.spec
	defer func() { v.spec = spec }()
	names := make(map[string]string)
	for _, p := range paths {
		names[p] = p
	}
	for _, base := range []string{"/bin", "/sbin", "/lib", "/lib64"} {
		usr := "/usr" + base
		needed := false
		for _, p := range paths {
			if strings.HasPrefix(p, base+"/") || strings.HasPrefix(p, usr+"/") {
				needed = true
				break
			}
		}
		if !needed {
			continue
		}
		v.spec = contract.Spec{Files: []string{base, usr}}
		a, err := v.Stat(base)
		if err != nil || !a.IsDir {
			continue
		}
		b, err := v.Stat(usr)
		if err != nil || !b.IsDir || a.Ino == 0 || a.Ino != b.Ino || a.Dev != b.Dev {
			continue
		}
		for _, p := range paths {
			if strings.HasPrefix(p, usr+"/") {
				names[p[4:]] = p
			} else if strings.HasPrefix(p, base+"/") {
				names["/usr"+p] = p
			}
		}
	}
	return names
}

func missingDatabase(spec contract.Spec) contract.Reader {
	return func(in contract.Input) contract.Result {
		for _, p := range spec.Files {
			if strings.ContainsAny(p, "*?[") {
				continue
			}
			if _, err := in.Files.Stat(p); !errors.Is(err, contract.ErrNotExist) {
				return contract.Result{Status: "not_collected"}
			}
		}
		return contract.Result{Status: "absent"}
	}
}

func (r *Registry) resolveOwnership(ctx context.Context, place Place, targets []collected) {
	ids := make(map[string]fileID)
	status := make(map[string]string)
	recognized := make(map[fileID]bool)
	complete := true
	for _, t := range targets {
		status[t.Family] = t.Status
		if t.Family != "programs" {
			for _, owner := range t.Owners {
				recognized[fileID{owner.Device, owner.Inode}] = true
			}
		}
		for _, c := range t.pending {
			p := resolved(c)
			if local(p) {
				continue
			}
			id := fileID{c.Device, c.Inode}
			if prev, ok := ids[p]; ok && prev != id {
				complete = false
			}
			ids[p] = id
		}
	}
	for _, program := range place.Programs {
		id := fileID{program.Device, program.Inode}
		if known, ok := ids[program.Resolved]; ok && known == id && program.Path != "" {
			if prior, ok := ids[program.Path]; ok && prior != id {
				complete = false
			}
			ids[program.Path] = id
		}
	}
	paths := make([]string, 0, len(ids))
	for p := range ids {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	owned := make(map[fileID]bool)
	reason := ""
	exhausted := false
	const limit = 120 * time.Second
	ctxForFinalize := ctx
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for _, spec := range r.slots {
		if len(paths) == 0 || spec.Kind != "package_database" || status[spec.Family] == "absent" {
			continue
		}
		var matches []string
		probe := spec.Read == nil
		switch {
		case probe:
			spec.Read = missingDatabase(spec)
		case status[spec.Family] != "read" || spec.Owned == nil:
			complete = false
			continue
		default:
			spec.Read = func(in contract.Input) contract.Result {
				names := spellings(in.Files.(*view), paths)
				query := make([]string, 0, len(names))
				for p := range names {
					query = append(query, p)
				}
				slices.Sort(query)
				found, err := spec.Owned(in, query)
				if err != nil {
					return contract.Result{Status: "unreadable"}
				}
				matches = nil
				for _, p := range found {
					if names[p] == "" {
						return contract.Result{Status: "invalid"}
					}
					matches = append(matches, names[p])
				}
				return contract.Result{Status: "read"}
			}
		}
		answer := r.runOne(ctx, place, spec, limit, nil)
		if answer.reason != "" && reason != "mount_changed" {
			reason = answer.reason
		}
		exhausted = exhausted || answer.Status == "truncated"
		if probe {
			complete = complete && answer.Status == "absent"
			continue
		}
		if answer.Status != "read" || answer.sideFailures != 0 {
			complete = false
			continue
		}
		for _, p := range matches {
			owned[ids[p]] = true
		}
	}
	var programs contract.Spec
	for _, spec := range r.slots {
		if spec.Family == "programs" {
			programs = spec
		}
	}
	for i := range targets {
		t := &targets[i]
		var cleared []contract.UnprovenComponent
		seen := map[componentID]bool{}
		for _, c := range t.pending {
			id := key(c)
			if seen[id] || owned[id.fileID] || t.Family == "programs" && recognized[id.fileID] {
				continue
			}
			seen[id] = true
			if !complete && !local(resolved(c)) {
				count := ComponentCount(c.Component)
				t.Skipped += count
				// Only the Go tool reader defers components for ownership.
				if t.ToolResults != nil {
					goResult, ok := t.ToolResults["go"]
					if !ok || exhausted || reason != "" {
						t.ToolResults = nil
					} else {
						if goResult.Status == "read" {
							goResult.Status = "partial"
						}
						goResult.Skipped += count
						t.ToolResults["go"] = goResult
					}
				}
				t.AccessReason = reason
				if exhausted {
					t.Status, t.Reason = "truncated", "budget_exhausted"
				} else if t.Status == "read" {
					t.Status = "partial"
				}
				continue
			}
			if t.Family == "programs" && programs.Finalize != nil {
				cleared = append(cleared, c)
			} else {
				t.Components = append(t.Components, c.Component)
			}
		}
		if len(cleared) != 0 {
			r.finalizePrograms(ctxForFinalize, place, programs, cleared, t)
		}
	}
}

func (r *Registry) finalizePrograms(ctx context.Context, place Place, spec contract.Spec, cleared []contract.UnprovenComponent, t *collected) {
	count := 0
	for _, c := range cleared {
		count += ComponentCount(c.Component)
	}
	spec.Read = func(in contract.Input) contract.Result {
		res := spec.Finalize(in, slices.Clone(cleared))
		if len(res.Unproven) != 0 {
			return contract.Result{Status: "invalid"}
		}
		return res
	}
	out := r.runOne(ctx, place, spec, r.timeout, nil)
	t.SideFailures += out.sideFailures
	emitted := 0
	for _, component := range out.Components {
		emitted += ComponentCount(component)
	}
	if emitted < count {
		out.Skipped = max(out.Skipped, count-emitted)
		if out.Status == "read" || out.Status == "absent" {
			out.Status = "partial"
		}
	}
	t.Components = append(t.Components, out.Components...)
	t.mergeGap(out)
}
