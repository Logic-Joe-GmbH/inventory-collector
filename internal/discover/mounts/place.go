package mounts

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// PackageProof is the optional, metered parser of the package families.
// Only a completely parsed database with installed packages counts.
type PackageProof func(contract.View) (bool, error)

var osID = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,31}$")
var assignment = regexp.MustCompile("^[A-Z_][A-Z_0-9]*$")

func release(data []byte) bool {
	found := false
	if len(data) > 65536 || bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !assignment.MatchString(k) {
			return false
		}
		if k != "ID" {
			continue
		}
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		if found || !osID.MatchString(v) {
			return false
		}
		found = true
	}
	return found
}

func prove(view contract.View, packages PackageProof) (bool, error) {
	const limit = 64 << 10
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		var ok bool
		err := view.WithFile(p, contract.Limits{Read: limit, Memory: 3 * limit}, func(f contract.File) error {
			data, err := contract.ReadAll(f, limit)
			ok = err == nil && release(data)
			return err
		})
		if errors.Is(err, contract.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
		break
	}
	if packages != nil {
		return packages(view)
	}
	return false, fsaccess.ErrEmptyRoot
}

func (g *Group) Supported() bool {
	switch g.Runtime {
	case "docker", "podman", "cri-containerd":
		return true
	}
	return false
}

// A group is independent of the order of the PID list and of normal child
// turnover. A changed init, root, group or mount table invalidates its reads.
func (g *Group) Same(next *Group) bool {
	return next != nil && g.Runtime == next.Runtime && g.ID == next.ID &&
		g.PID == next.PID && g.init.start == next.init.start &&
		g.init.group == next.init.group && g.init.mounts == next.init.mounts && g.Problem == next.Problem
}

func (g *Group) Place(key identity.SlotKey, live func(context.Context, func(contract.Input) error) error, packages PackageProof) readers.Place {
	return readers.Place{
		Slot: key, PID: g.PID, Volume: volume,
		LocalOverlay: func(m fsaccess.Mount) bool {
			return g.host != nil && g.host.overlays[m] && sameRoot(m, g.root)
		},
		CheckProcess: func(ctx context.Context) error {
			if ctx.Err() != nil {
				return contract.ErrBudget
			}
			if g.Problem != nil {
				return g.Problem
			}
			if !g.Supported() || live == nil || g.PID == 0 {
				return fsaccess.ErrWrongRoot
			}
			return live(ctx, func(in contract.Input) error {
				return check(in, g.init, true, false)
			})
		},
		Prove: func(v contract.View) (bool, error) { return prove(v, packages) },
	}
}

// Homes consumes only the separately authorized passwd projection of the
// container. Family readers cannot open passwd. Never substitute host homes.
func Homes(data []byte) ([]string, bool) {
	if len(data) == 0 || len(data) > 1<<20 || data[len(data)-1] != '\n' {
		return nil, false
	}
	var out []string
	lines := 0
	for line := range strings.SplitSeq(string(data[:len(data)-1]), "\n") {
		lines++
		if len(line) > 8192 || lines > 8192 {
			return nil, false
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, ":", 8)
		if len(fields) != 7 {
			return nil, false
		}
		uid, ok := number(fields[2], 32)
		if !ok {
			return nil, false
		}
		if home := fields[5]; uid >= 1000 && uid != 65534 && clean(home) && home != "/" {
			out = append(out, strings.Clone(home))
		}
	}
	slices.Sort(out)
	return slices.Compact(out), true
}
