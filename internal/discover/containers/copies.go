package containers

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/mounts"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Contents is local input to the generation writer, never an envelope.
// A version's Count is the number of copies containing that exact evidence.
type Contents struct {
	Targets  []readers.Target
	Variants []Variant
}

type Variant struct {
	Target    string
	Component contract.Component
	Count     int
}

type Report struct {
	List        Target
	Unsupported []Target
	Slots       []Target
	Contents    map[identity.SlotKey]Contents `json:"-"`
	Retry       bool                          `json:"-"`
}

type aggregate struct {
	Contents
	positions map[string]int
	seen      map[string]int
	variants  map[[32]byte]int
	copies    int
}

func (a *aggregate) add(rows []readers.Target, remaining *int) error {
	if a.positions == nil {
		a.positions = make(map[string]int)
		a.seen = make(map[string]int)
		a.variants = make(map[[32]byte]int)
	}
	perCopy := make(map[[32]byte]bool)
	for _, row := range rows {
		a.seen[row.ID]++
		for _, c := range row.Components {
			b, err := json.Marshal(struct {
				ID        string
				Component contract.Component
			}{row.ID, c})
			if err != nil {
				return contract.ErrUnreadable
			}
			hash := sha256.Sum256(b)
			if perCopy[hash] {
				continue
			}
			perCopy[hash] = true
			if i, ok := a.variants[hash]; ok {
				a.Variants[i].Count++
			} else {
				if len(b) > *remaining {
					return contract.ErrBudget
				}
				*remaining -= len(b)
				a.variants[hash] = len(a.Variants)
				a.Variants = append(a.Variants, Variant{row.ID, c, 1})
			}
		}
		row.Components, row.Owners = nil, nil
		if i, ok := a.positions[row.ID]; ok {
			prev := &a.Targets[i]
			if prev.Status != row.Status {
				prev.Status = "partial"
			}
			// A conflict in any one copy is evidence for an invalid RPM
			// target. Never infer it from files in different copies.
			if row.Kind == "package_database" && row.ID == "container:"+string(row.Slot)+"/packages:rpm" {
				if prev.Status == "invalid" && row.Reason == "conflicting_databases" {
					prev.Reason = row.Reason
				} else if prev.Status == "partial" && prev.Reason == "conflicting_databases" {
					prev.Reason = ""
				}
			}
			prev.Skipped += row.Skipped
			continue
		}
		a.positions[row.ID] = len(a.Targets)
		a.Targets = append(a.Targets, row)
	}
	a.copies++
	return nil
}

func (a *aggregate) finish(complete bool) Contents {
	for i, row := range a.Targets {
		if (!complete || a.seen[row.ID] != a.copies) && (row.Status == "read" || row.Status == "absent") {
			a.Targets[i].Status = "partial"
		}
	}
	return a.Contents
}

func (t *Target) miss(status, reason string) {
	t.Skipped++
	if t.Status == "read" || status == "truncated" {
		t.Status = status
	}
	if reason != "" && !slices.Contains(t.Reasons, reason) {
		t.Reasons = append(t.Reasons, reason)
	}
}

func (s *Search) hung() bool { return s.options.Hung != nil && s.options.Hung() }

// CheckProcess treats an unsuccessful comparison as a changed identity.
// Keep a failed read distinct from a comparison of two different values.
// Each check borrows its own view, including concurrent checks by readers.
type processView struct {
	contract.View
	err error
}

func (v *processView) ReadProc(pid int, name string, limit int64) ([]byte, error) {
	b, err := v.View.ReadProc(pid, name, limit)
	if err != nil && !errors.Is(err, contract.ErrNotExist) {
		v.err = err
	}
	return b, err
}

func (s *Search) checkHost(ctx context.Context, check func(contract.Input) error) error {
	return s.options.Source.Host(ctx, func(in contract.Input) error {
		v := &processView{View: in.Files}
		in.Files = v
		err := check(in)
		if v.err != nil {
			return v.err
		}
		return err
	})
}

func (s *Search) readCopy(g *mounts.Group, key identity.SlotKey, run func(readers.Place) []readers.Target) ([]readers.Target, error) {
	if g.Problem != nil {
		return nil, g.Problem
	}
	place := g.Place(key, s.checkHost, s.options.Packages)
	if err := place.CheckProcess(context.Background()); err != nil {
		return nil, err
	}
	if s.options.Passwd != nil {
		data, err := s.options.Passwd(place)
		if err != nil {
			return nil, err
		}
		homes, ok := mounts.Homes(data)
		if !ok {
			return nil, fsaccess.ErrUnreadable
		}
		place.Homes = homes
	}
	if s.hung() {
		return nil, contract.ErrBudget
	}
	rows := run(place)
	if s.hung() {
		return nil, contract.ErrBudget
	}
	if err := place.CheckProcess(context.Background()); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fsaccess.ErrUnreadable
	}
	unreadable := false
	for _, row := range rows {
		if row.Slot != key || !strings.HasPrefix(row.ID, "container:"+string(key)+"/") {
			return nil, fsaccess.ErrWrongRoot
		}
		switch row.AccessReason {
		case "mount_changed":
			return nil, fsaccess.ErrChanged
		case "mount_skipped":
			return nil, fsaccess.ErrMountSkipped
		case "wrong_root":
			return nil, fsaccess.ErrWrongRoot
		case "empty_root":
			return nil, fsaccess.ErrEmptyRoot
		case "path_changed":
			return nil, fsaccess.ErrChanged
		case "close_failed", "descriptor_limit":
			return nil, fsaccess.ErrUnreadable
		}
		if row.Status == "unreadable" {
			unreadable = true
		}
	}
	if unreadable && !slices.ContainsFunc(rows, func(row readers.Target) bool {
		return row.Status != "unreadable" && row.Status != "not_collected"
	}) {
		return nil, fsaccess.ErrUnreadable
	}
	return rows, nil
}

func allOff(rows []readers.Target) bool {
	for _, row := range rows {
		if row.Status != "not_collected" {
			return false
		}
	}
	return true
}

// Collect runs once after registry confirmation. Limit only the contents.
// Retry asks the supervisor for the one fresh mount namespace allowed by
// 4.2. Never retry by trusting a replacement PID in the old namespace.
func (s *Search) Collect(confirmed readers.Target, run func(readers.Place) []readers.Target) Report {
	r := Report{List: s.target, Unsupported: s.unsupported, Contents: make(map[identity.SlotKey]Contents)}
	if !s.options.Enabled {
		return Report{List: target("not_collected")}
	}
	want := result(s.target)
	if confirmed.ID != "containers" || confirmed.Kind != "container_list" || confirmed.Slot != identity.Host {
		return Report{List: target("unreadable")}
	}
	if confirmed.Status != want.Status || confirmed.Reason != want.Reason || confirmed.Skipped != want.Skipped {
		if confirmed.Status == "partial" && confirmed.Reason == "list_changed" {
			return changed()
		}
		if confirmed.Status == "partial" && confirmed.Reason == "identity_unknown" {
			return Report{List: target("partial", "identity_unknown")}
		}
		if confirmed.Status == "truncated" {
			return Report{List: failed("truncated", "")}
		}
		return Report{List: target("unreadable")}
	}
	if s.target.Slots == nil {
		return r
	}
	// A complete list and a complete scan disagree, even if the same
	// mismatch is still present in the final scan.
	r.Retry = want.Reason == "list_changed" && !s.snapshot.Incomplete
	remaining := readers.MaxInventory
	lost := make(map[identity.SlotKey]error)
	i := 0
	for _, slot := range *s.target.Slots {
		key := slot.Key
		t := Target{ID: "container:" + string(key), Kind: "container_slot", Status: "read"}
		t.Prefix = t.ID + "/"
		var a aggregate
		before := remaining
		for range slot.Count {
			c := s.copies[i]
			i++
			if i > readers.MaxContainers || remaining == 0 {
				t.miss("truncated", "budget_exhausted")
				continue
			}
			if lost[key] != nil {
				continue
			}
			if c.group == nil {
				t.miss("not_collected", "list_changed")
				continue
			}
			if run == nil {
				t.miss("not_collected", "")
				continue
			}
			rows, err := s.readCopy(c.group, key, run)
			if s.hung() {
				return Report{List: failed("truncated", "budget_exhausted")}
			}
			switch {
			case errors.Is(err, fsaccess.ErrChanged), errors.Is(err, fsaccess.ErrMountChanged):
				lost[key] = err
			case errors.Is(err, fsaccess.ErrWrongRoot):
				t.miss("unreadable", "wrong_root")
			case errors.Is(err, fsaccess.ErrEmptyRoot):
				t.miss("unreadable", "empty_root")
			case errors.Is(err, contract.ErrBudget):
				t.miss("truncated", "budget_exhausted")
			case errors.Is(err, fsaccess.ErrMountSkipped):
				t.miss("not_collected", "mount_skipped")
			case err != nil:
				t.miss("unreadable", "")
			case allOff(rows):
				t.miss("not_collected", "")
			default:
				for _, row := range rows {
					switch row.Status {
					case "read", "absent", "not_collected":
					case "truncated":
						if row.Reason == "budget_exhausted" {
							t.miss("truncated", "budget_exhausted")
						} else {
							t.miss("truncated", "")
						}
					default:
						t.miss("partial", "")
					}
				}
				if err := a.add(rows, &remaining); err != nil {
					a = aggregate{}
					if errors.Is(err, contract.ErrBudget) {
						remaining = 0
						t.miss("truncated", "budget_exhausted")
					} else {
						t.miss("unreadable", "")
					}
				}
			}
		}
		if lost[key] != nil {
			remaining = before
		} else if a.copies > 0 {
			if t.Status == "not_collected" || t.Status == "unreadable" {
				t.Status = "partial"
			}
			r.Contents[key] = a.finish(t.Status == "read")
		}
		r.Slots = append(r.Slots, t)
	}
	next := mounts.Scan(s.options.Source)
	if next.Truncated {
		return Report{List: failed("truncated", "")}
	}
	var current list
	var status string
	err := s.options.Source.Host(context.Background(), func(in contract.Input) error {
		current, status = load(in, s.options.Owner)
		return nil
	})
	if errors.Is(err, contract.ErrBudget) || status == "truncated" {
		return Report{List: failed("truncated", "")}
	}
	if err == nil && status == "read" && current.Generation != s.list.Generation && !s.list.same(current) {
		return changed()
	}
	reason, restart := s.compare(next, lost)
	// Only a comparison, disappearance of the previously read list or
	// explicit change evidence justifies a fresh namespace.
	r.Retry = r.Retry || restart || reason == "list_changed" ||
		errors.Is(err, fsaccess.ErrMountChanged) || errors.Is(err, fsaccess.ErrChanged) ||
		err == nil && (status == "not_collected" || status == "read" && !s.list.same(current))
	if reason != "" || err != nil || status != "read" || !s.list.same(current) {
		if r.List.Status != "truncated" {
			r.List.Status = "partial"
			if reason == "" {
				reason = "identity_unknown"
			}
			r.List.Reasons = []string{reason}
		}
	}
	for i, slot := range *s.target.Slots {
		t := &r.Slots[i]
		if cause := lost[slot.Key]; cause != nil {
			delete(r.Contents, slot.Key)
			t.Skipped = slot.Count
			if errors.Is(cause, fsaccess.ErrChanged) || errors.Is(cause, fsaccess.ErrMountChanged) {
				t.Status, t.Reasons = "stale", []string{"list_changed"}
				r.Retry = true
			} else if errors.Is(cause, contract.ErrBudget) {
				t.Status, t.Reasons = "truncated", []string{"budget_exhausted"}
			} else {
				t.Status, t.Reasons = "unreadable", nil
			}
			continue
		}
		if r.List.Status != "read" && t.Status == "read" {
			t.Status = "partial"
			for j, row := range r.Contents[slot.Key].Targets {
				if row.Status == "read" || row.Status == "absent" {
					r.Contents[slot.Key].Targets[j].Status = "partial"
				}
			}
		}
	}
	return r
}

func changed() Report {
	return Report{List: target("partial", "list_changed"), Retry: true}
}

// Compare the group set separately from the evidence for each slot.
// A different number of unreadable processes says nothing about either.
func (s *Search) compare(next *mounts.Snapshot, lost map[identity.SlotKey]error) (string, bool) {
	old := s.snapshot
	reason, restart := "", false
	if next.Incomplete && !old.Incomplete {
		reason = "identity_unknown"
	}
	missing := func(g *mounts.Group) {
		if g.Runtime == "docker" || s.keys[g] != "" {
			reason = "list_changed"
		} else if reason == "" {
			reason = "identity_unknown"
		}
	}
	byGroup := make(map[string]*mounts.Group)
	for _, g := range next.Groups {
		byGroup[g.Runtime+":"+g.ID] = g
	}
	for _, g := range old.Groups {
		id := g.Runtime + ":" + g.ID
		now := byGroup[id]
		delete(byGroup, id)
		// The init can disappear between its root and full table reads,
		// including on the final scan after this slot supplied contents.
		if now != nil && (now.Problem == fsaccess.ErrChanged || g.Problem == fsaccess.ErrChanged) {
			restart = true
			if key, ok := s.keys[g]; ok {
				lost[key] = fsaccess.ErrChanged
			}
			continue
		}
		// Incomplete evidence invalidates this slot, but does not prove a
		// departure. Never overwrite an earlier observation of a restart.
		if g.Same(now) {
			continue
		}
		if now == nil && next.Incomplete || now != nil &&
			(now.Problem != nil || g.Problem != nil) && (now.PID == 0 || now.PID == g.PID) {
			if key, ok := s.keys[g]; ok && lost[key] == nil {
				lost[key] = fsaccess.ErrUnreadable
				if g.Problem == contract.ErrBudget || now != nil && now.Problem == contract.ErrBudget {
					lost[key] = contract.ErrBudget
				}
			}
			continue
		}
		if now == nil {
			missing(g)
		}
		restart = true
		if key, ok := s.keys[g]; ok {
			lost[key] = fsaccess.ErrChanged
		}
	}
	for _, added := range byGroup {
		missing(added)
	}
	return reason, restart
}
