package discover

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Until all targets (including containers) are known and every component
// fits, keep the original run-wide verdict. Zero groups means one fallback
// java_search target, to be replaced rather than counted as a second gap.
type javaRun struct {
	first, groups int
	trees         contract.JavaTrees
}

func (inv *inventory) scopeJava(remaining int) {
	const prefix = "java_archives:"
	rows := slices.Clone(inv.Targets)
	index := make(map[string]int)
	for i, row := range rows {
		index[row.ID] = i
	}
	seen := make(map[identity.InstanceKey]bool)
	for _, run := range inv.javaRuns {
		total := 0
		var extra []identity.InstanceKey
		for key, tree := range run.trees {
			if tree == nil || run.trees[tree.Root] != tree || !digestKey(string(key)) || seen[key] || len(seen) >= 10000 {
				return
			}
			seen[key] = true
			id := prefix + string(key)
			i, exists := index[id]
			if exists && (i < run.first || i >= run.first+run.groups) {
				return // another run owns this address
			}
			if key == tree.Root && tree.Skipped > 0 {
				total += tree.Skipped
				if !exists {
					extra = append(extra, key)
				}
			}
		}
		if total == 0 || total != rows[run.first].Skipped {
			return
		}
		// Count once on the outer address. No child in that tree is read,
		// even if its own metadata was complete.
		for i := run.first; i < run.first+run.groups; i++ {
			key := identity.InstanceKey(strings.TrimPrefix(rows[i].ID, prefix))
			tree := run.trees[key]
			if tree == nil {
				return
			}
			rows[i] = javaTarget(key, tree)
		}
		slices.Sort(extra)
		if run.groups == 0 {
			rows[run.first] = javaTarget(extra[0], run.trees[extra[0]])
			extra = extra[1:]
		}
		if len(rows)+len(extra) > 10000 {
			return
		}
		for _, key := range extra {
			rows = append(rows, javaTarget(key, run.trees[key]))
		}
	}
	// Match pack's envelope allowance. Extra addresses must never crowd out
	// an existing component or force the inventory over the wire limit.
	base := *inv
	base.Targets, base.Components = rows, inv.Components[:0]
	raw, err := json.Marshal(base)
	if err == nil && len(raw)+48*len(rows) <= remaining {
		inv.Targets = rows
	}
}

func javaTarget(key identity.InstanceKey, tree *contract.JavaTree) detect.Target {
	id := "java_archives:" + string(key)
	row := detect.Target{ID: id, Kind: "java_archives", RefPrefix: id + "/", Status: "read"}
	if tree.Skipped > 0 {
		row.Status = "partial"
		if key == tree.Root {
			row.Skipped = tree.Skipped
			if tree.Reason != "" {
				row.Reasons = []string{tree.Reason}
			}
		}
	}
	return row
}
