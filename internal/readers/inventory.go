package readers

import (
	"errors"
	"slices"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

type Detail uint8

const (
	Required Detail = iota
	Transitive
	ArchiveOrProgram
	ContainerContent
	Enumeration
)

// Part is one indivisible encoded unit, including its delimiter. Count is
// the number of entries it represents. A container's remaining parts go
// together. Enumeration is independent of the content of any slot.
type Part struct {
	Target int
	Bytes  int
	Count  int
	Detail Detail
}

// Fit returns one keep flag per part and marks affected targets in place.
// Reserve the envelope and ALL target states (including the largest possible
// counters) in mandatory before packing. No mutation on a failed fit.
func Fit(mandatory int, targets []Target, parts []Part) ([]bool, error) {
	return fit(MaxInventory, mandatory, targets, parts)
}

func fit(limit, mandatory int, targets []Target, parts []Part) ([]bool, error) {
	invalid := errors.New("invalid inventory accounting")
	overflow := errors.New("mandatory inventory exceeds limit")
	if mandatory < 0 || mandatory > limit || len(targets) > 10000 {
		return nil, overflow
	}
	total := int64(mandatory)
	keep := make([]bool, len(parts))
	groups := map[identity.SlotKey][]int{}
	for i, part := range parts {
		if part.Target < 0 || part.Target >= len(targets) || part.Bytes <= 0 ||
			part.Count <= 0 || part.Detail > Enumeration || int64(part.Bytes) > 1<<62-total {
			return nil, invalid
		}
		t := targets[part.Target]
		if (part.Detail == Enumeration) != (t.Kind == "container_list") ||
			(part.Detail == ContainerContent && (t.Slot == identity.Host || t.Slot == "")) {
			return nil, invalid
		}
		total += int64(part.Bytes)
		keep[i] = true
		if t.Slot != identity.Host && t.Slot != "" && part.Detail != Enumeration {
			groups[t.Slot] = append(groups[t.Slot], i)
		}
	}
	skipped := make([]int, len(targets))
	drop := func(i int) bool {
		if !keep[i] {
			return true
		}
		part := parts[i]
		n := part.Target
		skipped[n] += part.Count
		total -= int64(part.Bytes)
		keep[i] = false
		return skipped[n] > 0 && targets[n].Skipped+skipped[n] > 0
	}
	for _, priority := range []Detail{Transitive, ArchiveOrProgram, ContainerContent, Enumeration} {
		if total <= int64(limit) {
			break
		}
		if priority == ContainerContent {
			var keys []identity.SlotKey
			for key := range groups {
				keys = append(keys, key)
			}
			slices.Sort(keys)
			for _, key := range keys {
				if total <= int64(limit) {
					break
				}
				for _, i := range groups[key] {
					if !drop(i) {
						return nil, invalid
					}
				}
			}
			continue
		}
		for i, part := range parts {
			if total <= int64(limit) {
				break
			}
			if part.Detail == priority && !drop(i) {
				return nil, invalid
			}
		}
	}
	if total > int64(limit) {
		return nil, overflow
	}
	for i, count := range skipped {
		if count > 0 {
			targets[i].Status = "truncated"
			targets[i].Skipped += count
		}
	}
	return keep, nil
}
