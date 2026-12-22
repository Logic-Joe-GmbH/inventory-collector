package observe

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	maxGroups = 2000
	maxPorts  = 4096
	maxSafe   = 1<<53 - 1
)

// Keep the three independent readers within the same 1 MiB envelope,
// including when an earlier reader has timed out. The remaining 164 KiB
// cover 512 fixed-width disk rows, 200 slot rows and envelope metadata.
// Charge compact wire rows, including their separator, before reporting read.
func fit[T any](rows []T, remaining int, c *coverage, meter contract.Meter) []T {
	for i, row := range rows {
		b, err := json.Marshal(row)
		remaining -= len(b) + 1
		if err != nil || remaining < 0 || !meter.Active() {
			c.skip(len(rows)-i, true)
			return rows[:i]
		}
	}
	return rows
}

// Confirm runs after the host registry has closed its roots. Never even
// inspect a timed-out reader's storage: it could still be writing to it.
func (s *Search) Confirm(targets []readers.Target) Values {
	var values Values
	for _, t := range targets {
		if t.Slot != identity.Host || t.ID != t.Family || t.Kind != t.Family ||
			t.AccessReason != "" || t.Reason == "budget_exhausted" ||
			(t.Status != "read" && t.Status != "partial" && t.Status != "truncated") {
			continue
		}
		match := func(r contract.Result) bool {
			return t.Status == r.Status && t.Reason == r.Reason && t.Skipped == r.Skipped
		}
		switch t.Family {
		case "processes":
			if match(s.results[0]) {
				values.Processes = s.out.Processes
			}
		case "resources":
			if match(s.results[1]) {
				values.Resources = s.out.Resources
			}
		case "ports":
			if match(s.results[2]) {
				values.Ports = s.out.Ports
			}
		}
	}
	return values
}

type coverage struct{ contract.Result }

func (c *coverage) skip(n int, limit bool) {
	c.Skipped += n
	if limit {
		c.Status = "truncated"
	} else if c.Status != "truncated" {
		c.Status = "partial"
	}
}

func (c *coverage) unknown(n int) {
	c.skip(n, false)
	c.Reason = "identity_unknown"
}

func failure(err error) contract.Result {
	if errors.Is(err, contract.ErrBudget) || errors.Is(err, contract.ErrTooLarge) {
		return contract.Result{Status: "truncated", Skipped: 1}
	}
	return contract.Result{Status: "unreadable", Skipped: 1}
}

func (s *Search) locate(pid int) Location {
	if s.Lookup == nil || pid <= 0 {
		return Location{}
	}
	loc := s.Lookup(pid)
	if loc.Slot != identity.Host && (!s.Containers || !validSlot(loc.Slot)) {
		loc.Slot = ""
	}
	return loc
}

func validSlot(slot identity.SlotKey) bool {
	return len(slot) == 64 && strings.Trim(string(slot), "0") != "" &&
		strings.Trim(string(slot), "0123456789abcdef") == ""
}

func wireSlot(slot identity.SlotKey) identity.SlotKey {
	if slot == identity.Host {
		return ""
	}
	return slot
}

func owner(uid uint64) string {
	switch {
	case uid == 0:
		return "root"
	case uid < 1000:
		return "system:" + strconv.FormatUint(uid, 10)
	default:
		return "person"
	}
}

// ReadProc charges the successful buffer to the lease until released.
// The callback may keep derived values, never a slice of the buffer.
func proc(in contract.Input, pid int, name string, limit int64, parse func([]byte) bool) error {
	if !in.Budget.Active() {
		return contract.ErrBudget
	}
	data, err := in.Files.ReadProc(pid, name, limit)
	if err != nil {
		return err
	}
	defer in.Budget.Release(int64(len(data)))
	if int64(len(data)) > limit {
		return contract.ErrTooLarge
	}
	if len(data) == 0 || data[len(data)-1] != '\n' || !parse(data) {
		return contract.ErrUnreadable
	}
	return nil
}
