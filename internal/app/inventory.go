package app

import (
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
)

// Keep a private tree for sorting, redaction and packing. The verified tree
// remains immutable for the comparison with the generation before each POST.
func cloneTree(items []bom.Component) []bom.Component {
	out := slices.Clone(items)
	for i := range out {
		out[i].Properties = slices.Clone(out[i].Properties)
		out[i].Components = cloneTree(out[i].Components)
	}
	return out
}

// The discovery already bounded its own file. Direct host data, dependency
// edges and the outer envelope now compete for the same bytes. Work only on
// complete subtrees. The last check of the actual body is authoritative.
func trimInventory(targets []detect.Target, doc, found *bom.Document, excess int) []detect.Target {
	byID, prefix := map[string]*detect.Target{}, map[string]*detect.Target{}
	for i := range targets {
		t := &targets[i]
		byID[t.ID], prefix[t.RefPrefix] = t, t
	}
	automatic, direct := map[string]bool{}, map[string]bool{}
	for _, c := range found.Components {
		automatic[c.BOMRef] = true
	}
	for _, d := range doc.Dependencies {
		for _, ref := range d.DependsOn {
			direct[ref] = true
		}
	}
	mark := func(t *detect.Target, n int) {
		if t == nil || n == 0 {
			return
		}
		before, _ := bom.Encode(t)
		t.Status = detect.StatusTruncated
		t.Skipped += n
		after, _ := bom.Encode(t)
		excess += len(after) - len(before)
	}
	drop := func(c bom.Component, target *detect.Target) int {
		raw, _ := bom.Encode(c)
		excess -= len(raw)
		n := bom.Count([]bom.Component{c})
		mark(target, n)
		mark(byID["discovery"], n)
		return n
	}
	// Direct dependencies and CMS evidence remain mandatory.
	for i := range doc.Components {
		c := &doc.Components[i]
		if !automatic[c.BOMRef] || !strings.HasPrefix(c.BOMRef, "app:") {
			continue
		}
		c.Components = slices.DeleteFunc(c.Components, func(child bom.Component) bool {
			group, _, _ := strings.Cut(strings.TrimPrefix(child.BOMRef, c.BOMRef+"/"), "/")
			t := prefix[c.BOMRef+"/"+group+"/"]
			if excess <= 0 || direct[child.BOMRef] || t == nil || t.Kind != detect.KindLockfile {
				return false
			}
			drop(child, t)
			return true
		})
	}
	doc.Components = slices.DeleteFunc(doc.Components, func(c bom.Component) bool {
		first, _, _ := strings.Cut(c.BOMRef, "/")
		t := prefix[first+"/"]
		if excess <= 0 || !automatic[c.BOMRef] || t == nil || (t.Kind != "java_archives" && t.Kind != "programs" && t.Kind != "go_binaries") {
			return false
		}
		drop(c, t)
		return true
	})
	// Components are sorted by reference. Finish a selected slot even if
	// dropping its first component already reclaimed enough space.
	children := map[string][]*detect.Target{}
	for i := range targets {
		slot, _, child := strings.Cut(targets[i].ID, "/")
		if child && strings.HasPrefix(slot, "container:") {
			children[slot] = append(children[slot], &targets[i])
		}
	}
	var dropping string
	doc.Components = slices.DeleteFunc(doc.Components, func(c bom.Component) bool {
		slot, rest, _ := strings.Cut(c.BOMRef, "/")
		if !automatic[c.BOMRef] || !strings.HasPrefix(slot, "container:") || (excess <= 0 && slot != dropping) {
			return false
		}
		if slot != dropping {
			dropping = slot
			// A complete sibling cannot refer to an incomplete parent.
			// Budget these changes before deciding about the next slot.
			for _, t := range children[slot] {
				if t.Status == detect.StatusRead {
					t.Status = detect.StatusPartial
					excess += len(detect.StatusPartial) - len(detect.StatusRead)
				}
			}
		}
		local, _, _ := strings.Cut(rest, "/")
		mark(byID[slot], drop(c, byID[slot+"/"+local]))
		return true
	})
	if list := byID["containers"]; excess > 0 && list != nil && list.Count != nil {
		mark(list, max(1, *list.Count))
		list.Count, list.Slots, list.Unassigned, list.Generation = nil, nil, nil, ""
		targets = slices.DeleteFunc(targets, func(t detect.Target) bool {
			return strings.HasPrefix(t.ID, "container:")
		})
	}
	return targets
}
