package observe

import (
	"slices"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type resourceSource interface {
	System() (fsaccess.System, error)
	Disks([]byte, func() bool) (fsaccess.Disks, error)
	MemoryCurrent(int) (uint64, error)
}

func (s *Search) Resources(in contract.Input) contract.Result {
	s.out.Resources, s.results[1] = s.resources(in, s.Policy)
	return s.results[1]
}

func (s *Search) resources(in contract.Input, source resourceSource) (*Resources, contract.Result) {
	// Includes verification tables, bounded proc buffers and disk metadata.
	const work = 80 << 20
	if !in.Budget.Reserve(work) {
		return nil, failure(contract.ErrBudget)
	}
	defer in.Budget.Release(work)
	sys, err := source.System()
	if err != nil || sys.Unit == 0 || sys.Cores <= 0 || sys.RAM == 0 || sys.RAMFree > sys.RAM ||
		sys.SwapFree > sys.Swap || max(sys.RAM, sys.Swap) > maxSafe/sys.Unit {
		return nil, failure(err)
	}
	out := &Resources{
		RAM: sys.RAM * sys.Unit, RAMFree: sys.RAMFree * sys.Unit,
		Swap: sys.Swap * sys.Unit, SwapFree: sys.SwapFree * sys.Unit,
		Cores: sys.Cores, Filesystems: []Filesystem{}, Slots: []Memory{},
	}
	for i, load := range sys.Loads {
		out.Load[i] = float64(load) / 65536
	}
	var disks fsaccess.Disks
	if view, ok := in.Files.(interface {
		ObserveDisks() (fsaccess.Disks, error)
	}); ok {
		disks, err = view.ObserveDisks()
	} else {
		// Isolated adapters without a registry lease supply their own view.
		var diskErr error
		err = proc(in, 1, "mountinfo", 4<<20, func(raw []byte) bool {
			disks, diskErr = source.Disks(raw, in.Budget.Active)
			return true
		})
		if err == nil {
			err = diskErr
		}
	}
	var c coverage
	c.Status = "read"
	if err != nil {
		disks = fsaccess.Disks{Skipped: 1}
	}
	if disks.Skipped > 0 {
		c.skip(disks.Skipped, false)
	}
	if disks.Limited > 0 {
		c.skip(disks.Limited, true)
	}
	for i, d := range disks.Local {
		if !in.Budget.Active() || i >= 512 {
			c.skip(len(disks.Local)-i, true)
			break
		}
		f, ok := disk(in.Names, d)
		if !ok {
			c.skip(1, false)
			continue
		}
		out.Filesystems = append(out.Filesystems, f)
	}
	if s.Containers {
		s.memory(in, source, out, &c)
	}
	return out, c.Result
}

func disk(names *identity.Policy, d fsaccess.Disk) (Filesystem, bool) {
	if d.BlockSize == 0 || d.Blocks > maxSafe/d.BlockSize || d.Available > d.Free ||
		d.Free > d.Blocks || d.FreeFiles > d.Files || d.Files-d.FreeFiles > maxSafe {
		return Filesystem{}, false
	}
	// A bind alias may hide a private path. Even on a whole filesystem
	// only standard, fixed host locations can be positively classified.
	origin := identity.Sensitive
	if d.Root == "/" {
		switch d.Point {
		case "/", "/boot", "/boot/efi", "/usr", "/usr/local", "/var", "/var/lib", "/var/log", "/srv":
			origin = identity.Verified
		}
	}
	n, err := names.Local(identity.Mount, identity.Host, d.Point, origin)
	if err != nil {
		return Filesystem{}, false
	}
	if n.Label != "" {
		n.Key = ""
	}
	return Filesystem{
		Key: n.Key, Mount: n.Label, Type: d.Type, Size: d.BlockSize * d.Blocks,
		Free: d.BlockSize * d.Available, Used: d.BlockSize * (d.Blocks - d.Free),
		UsedInodes: d.Files - d.FreeFiles,
	}, true
}

func (s *Search) memory(in contract.Input, source resourceSource, out *Resources, c *coverage) {
	ids := slices.Clone(s.Starts)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	limited := len(ids) > readers.MaxContainers
	if limited {
		c.Status = "truncated"
	}
	if s.Incomplete {
		c.unknown(max(1, len(ids)))
		return
	}

	// An unassigned start could be another copy of any slot. Prove the
	// entire membership before choosing which cgroups to measure.
	type member struct {
		pid int
		loc Location
	}
	type group struct {
		Memory
		copies  []member
		invalid bool
	}
	bySlot := make(map[identity.SlotKey]*group)
	var groups []*group
	lookup := func(pid int) (Location, bool) {
		if !in.Budget.Active() {
			c.skip(len(ids), true)
			return Location{}, false
		}
		loc := s.locate(pid)
		if pid <= 1 || loc.Slot == "" || loc.Slot == identity.Host || loc.Departed || loc.Start == 0 {
			c.unknown(len(ids))
			return Location{}, false
		}
		return loc, true
	}
	for _, pid := range ids {
		loc, ok := lookup(pid)
		if !ok {
			return
		}
		g := bySlot[loc.Slot]
		if g == nil {
			g = &group{Memory: Memory{Slot: loc.Slot}}
			bySlot[loc.Slot] = g
			groups = append(groups, g)
		}
		g.copies = append(g.copies, member{pid, loc})
	}
	if limited {
		// Maximize whole slots, breaking ties by lowest PID.
		slices.SortStableFunc(groups, func(a, b *group) int {
			return len(a.copies) - len(b.copies)
		})
	}
	check := func(m member) bool {
		now, ok := lookup(m.pid)
		if !ok {
			return false
		}
		if now != m.loc {
			c.Reason = "identity_unknown"
			bySlot[m.loc.Slot].invalid = true
			if other := bySlot[now.Slot]; other != nil {
				other.invalid = true
			}
		}
		return true
	}
	remaining := readers.MaxContainers
	for _, g := range groups {
		if len(g.copies) > remaining {
			g.invalid = true
			continue
		}
		for _, m := range g.copies {
			if !check(m) {
				return
			}
			if g.invalid {
				break
			}
			remaining--
			n, err := source.MemoryCurrent(m.pid)
			if !check(m) {
				return
			}
			if err != nil || n > maxSafe-g.Bytes {
				g.invalid = true
				break
			}
			g.Bytes += n
		}
	}
	// Even an unmeasured copy may have joined a measured slot.
	for _, g := range groups {
		for _, m := range g.copies {
			if !check(m) {
				return
			}
		}
	}
	for _, g := range groups {
		if g.invalid {
			c.skip(len(g.copies), limited)
			continue
		}
		out.Slots = append(out.Slots, g.Memory)
	}
}
