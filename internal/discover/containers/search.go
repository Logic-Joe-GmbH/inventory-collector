package containers

import (
	"context"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/mounts"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/observe"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type Slot struct {
	Key        identity.SlotKey    `json:"slot_key"`
	Count      int                 `json:"count"`
	Images     []identity.ImageKey `json:"image_keys"`
	Name       string              `json:"name,omitempty"`
	ImageLabel string              `json:"image,omitempty"`
}

type Gap struct {
	Image      identity.ImageKey `json:"image_key"`
	Count      int               `json:"count"`
	Reason     string            `json:"reason"`
	ImageLabel string            `json:"image,omitempty"`
}

type Target struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	Status     string   `json:"status"`
	Prefix     string   `json:"ref_prefix,omitempty"`
	Reasons    []string `json:"reasons,omitempty"`
	Skipped    int      `json:"skipped,omitempty"`
	Runtime    string   `json:"runtime,omitempty"`
	StartedAt  string   `json:"-"`
	Generation string   `json:"generation,omitempty"`
	Count      *int     `json:"count,omitempty"`
	Slots      *[]Slot  `json:"slots,omitempty"`
	Unassigned *[]Gap   `json:"unassigned,omitempty"`
}

type Options struct {
	Hung     func() bool
	Source   mounts.Source
	Enabled  bool
	Owner    uint32 // confirmed UID of the list service
	Packages mounts.PackageProof
	// Optional authorized container-only projection, never the host's passwd.
	Passwd func(readers.Place) ([]byte, error)
}

type copyPlan struct {
	key   identity.SlotKey
	group *mounts.Group
}

type Search struct {
	options     Options
	snapshot    *mounts.Snapshot
	list        list
	target      Target
	unsupported []Target
	keys        map[*mounts.Group]identity.SlotKey
	copies      []copyPlan
}

func target(status string, reasons ...string) Target {
	return Target{ID: "containers", Kind: "container_list", Status: status, Reasons: reasons}
}

func failed(status, code string) Target {
	switch status {
	case "partial":
		return target(status, code)
	case "not_collected":
		return target(status, "no_container_list")
	case "truncated":
		t := target(status, "budget_exhausted")
		t.Skipped = 1
		return t
	}
	return target(status)
}

// New precedes the host Run so observation readers can use the same snapshot.
// Call only when containers or host observations are selected.
func New(opts Options) *Search {
	s := &Search{options: opts, target: target("not_collected"), keys: make(map[*mounts.Group]identity.SlotKey)}
	s.snapshot = mounts.Scan(opts.Source)
	if !opts.Enabled {
		return s
	}
	if opts.Source.Host == nil {
		s.target = failed("not_collected", "")
		return s
	}
	var names *identity.Policy
	var status string
	err := opts.Source.Host(context.Background(), func(in contract.Input) error {
		names = in.Names
		s.list, status = load(in, opts.Owner)
		return nil
	})
	if err != nil {
		s.list = list{}
		status = failure(err)
	}
	s.reconcile(names, status)
	return s
}

func (s *Search) reconcile(names *identity.Policy, status string) {
	byID := make(map[string]*mounts.Group)
	unsupported := make(map[string]int)
	for _, g := range s.snapshot.Groups {
		if !g.Supported() {
			unsupported[g.Runtime]++
		} else if _, seen := byID[g.ID]; seen {
			byID[g.ID] = nil
		} else {
			byID[g.ID] = g
		}
	}
	for runtime, n := range unsupported {
		s.unsupported = append(s.unsupported, Target{ID: "containers:unsupported:" + runtime, Kind: "container_list", Status: "unsupported", Runtime: runtime, Count: &n})
	}
	slices.SortFunc(s.unsupported, func(a, b Target) int { return strings.Compare(a.ID, b.ID) })
	if status != "read" {
		s.target = failed(status, s.list.Error)
		return
	}
	if names == nil {
		s.target = target("invalid")
		return
	}
	slots, gaps := []Slot{}, []Gap{}
	positions := make(map[identity.SlotKey]int)
	unknown := make(map[identity.ImageKey]int)
	type pair struct {
		key   identity.SlotKey
		image identity.ImageKey
	}
	images := make(map[pair]bool)
	var slotVotes, gapVotes []votes
	mismatch, unclear := false, s.snapshot.Incomplete
	for _, c := range s.list.Instances {
		g := byID[c.ID]
		if g == nil {
			mismatch = true
		}
		delete(byID, c.ID)
		image, err := names.ImageKey(c.ImageID)
		if err != nil {
			s.invalidate("invalid")
			return
		}
		p := c.Identity
		var key identity.SlotKey
		switch p.Kind {
		case "identity_unknown":
			i, ok := unknown[image]
			if !ok {
				i = len(gaps)
				unknown[image] = i
				gaps = append(gaps, Gap{Image: image, Reason: "identity_unknown"})
				gapVotes = append(gapVotes, votes{})
			}
			gaps[i].Count++
			gapVotes[i].add(c.imageLabel(names, identity.Host))
			gaps[i].ImageLabel = gapVotes[i].best
			continue
		case "compose":
			key, err = names.Slot("compose", p.Project, p.Role)
		default:
			key, err = names.Slot("coolify", p.Kind, p.UUID, p.Role, p.Preview)
		}
		if err != nil {
			s.invalidate("invalid")
			return
		}
		if g != nil {
			s.keys[g] = key
		}
		s.copies = append(s.copies, copyPlan{key, g})
		i, ok := positions[key]
		if !ok {
			i = len(slots)
			positions[key] = i
			slots = append(slots, Slot{Key: key, Name: c.serviceLabel(names, key)})
			slotVotes = append(slotVotes, votes{})
		} else if !c.Verified {
			slots[i].Name = ""
		}
		slotVotes[i].add(c.imageLabel(names, key))
		slots[i].ImageLabel = slotVotes[i].best
		slots[i].Count++
		if !images[pair{key, image}] {
			images[pair{key, image}] = true
			slots[i].Images = append(slots[i].Images, image)
		}
	}
	for _, g := range byID {
		if g != nil && g.Runtime != "docker" {
			unclear = true
		} else {
			mismatch = true
		}
	}
	for _, slot := range slots {
		slices.Sort(slot.Images)
	}
	slices.SortFunc(slots, func(a, b Slot) int { return strings.Compare(string(a.Key), string(b.Key)) })
	slices.SortFunc(gaps, func(a, b Gap) int { return strings.Compare(string(a.Image), string(b.Image)) })
	slices.SortStableFunc(s.copies, func(a, b copyPlan) int { return strings.Compare(string(a.key), string(b.key)) })
	t := target("read")
	switch {
	case s.snapshot.Truncated:
		t = failed("truncated", "")
	case mismatch:
		t = target("partial", "list_changed")
	case unclear:
		t = target("partial", "identity_unknown")
	case len(unsupported) > 0:
		t = target("partial")
		if unsupported["docker_rootless"]+unsupported["podman_rootless"] > 0 {
			t.Reasons = []string{"rootless_unsupported"}
		}
	}
	t.StartedAt = s.list.StartedAt
	t.Generation, t.Count, t.Slots, t.Unassigned = s.list.Generation, &s.list.Count, &slots, &gaps
	s.target = t
}

func (s *Search) invalidate(status string) {
	s.target = target(status)
	s.keys = nil
	s.copies = nil
}

func result(t Target) contract.Result {
	r := contract.Result{Status: t.Status, Skipped: t.Skipped}
	if len(t.Reasons) > 0 {
		switch t.Reasons[0] {
		case "identity_unknown", "no_container_list", "list_changed", "rootless_unsupported":
			r.Reason = t.Reasons[0]
		}
	}
	return r
}

// Read is the host adapter. It must see the file itself for the register
// to attest a successful primary read. No output is published from here.
func (s *Search) Read(in contract.Input) contract.Result {
	if !s.options.Enabled {
		return contract.Result{Status: "not_collected"}
	}
	if in.Slot != identity.Host {
		return contract.Result{Status: "invalid"}
	}
	if s.list.Status != "complete" {
		return result(s.target)
	}
	next, status := load(in, s.options.Owner)
	if status != "read" || next.Generation == s.list.Generation && !s.list.same(next) {
		return result(target("partial", "identity_unknown"))
	}
	if !s.list.same(next) {
		return result(target("partial", "list_changed"))
	}
	return result(s.target)
}

func (s *Search) Lookup(pid int) observe.Location {
	return s.snapshot.Lookup(pid, s.keys)
}

func (s *Search) Starts() []int    { return s.snapshot.Starts() }
func (s *Search) Incomplete() bool { return s.snapshot.Incomplete }

func (s *Search) NetworkPIDs() []int {
	var out []int
	for _, pid := range s.Starts() {
		if loc := s.Lookup(pid); loc.Network != 0 && loc.Slot != "" && loc.Slot != identity.Host {
			out = append(out, pid)
		}
	}
	return out
}
