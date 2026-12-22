package jslock

import (
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Keys and selectors are local to the parser. Only the names on a shortest
// path from a project to the installation contribute to its durable identity.
type edge struct {
	name, target string
}

type graph struct {
	meter     contract.Meter
	aliases   map[string]string
	children  map[string][]edge
	roots     []edge
	dev       []edge
	exhausted bool
}

func (g *graph) link(parent, name, target string, dev bool) {
	if g.exhausted || !g.meter.Reserve(128+int64(len(name)+len(target))) {
		g.exhausted = true
		return
	}
	e := edge{name, target}
	switch {
	case parent != "":
		g.children[parent] = append(g.children[parent], e)
	case dev:
		g.dev = append(g.dev, e)
	default:
		g.roots = append(g.roots, e)
	}
}

func (g *graph) walk(roots []edge) map[string]string {
	paths := map[string]string{}
	var queue []string
	visit := func(parent string, edges []edge) {
		slices.SortFunc(edges, func(a, b edge) int { return strings.Compare(a.name, b.name) })
		for _, e := range edges {
			id := e.target
			if actual, ok := g.aliases[id]; ok {
				id = actual
			}
			if _, visited := paths[id]; visited {
				continue
			}
			if len(parent)+len(e.name) > 4096 || !g.meter.Active() ||
				!g.meter.Reserve(128+int64(len(parent)+len(e.name))) {
				g.exhausted = true
				return
			}
			paths[id] = parent + e.name + "/"
			queue = append(queue, id)
		}
	}
	visit("", roots)
	for i := 0; i < len(queue) && !g.exhausted; i++ {
		visit(paths[queue[i]], g.children[queue[i]])
	}
	return paths
}

func (g *graph) assign(b *Batch, classic bool) {
	if !g.meter.Reserve(128 * int64(len(b.Entries))) {
		b.gap("truncated")
		return
	}
	// Yarn 1 has no project row. Start from selectors not referenced by
	// any other entry. An ambiguous chain is never resolved by file order.
	if classic {
		used := map[string]bool{}
		for _, edges := range g.children {
			for _, e := range edges {
				used[g.aliases[e.target]] = true
			}
		}
		for _, p := range b.Entries {
			if !used[p.Location] {
				g.link("", p.Name, p.Location, false)
			}
		}
	}
	runtime, development := g.walk(g.roots), g.walk(g.dev)
	if g.exhausted {
		b.gap("truncated")
		b.Entries = nil
		return
	}
	for i := range b.Entries {
		p := &b.Entries[i]
		chain := runtime[p.Location]
		if chain != "" && !classic {
			p.scope = "runtime"
		} else if chain == "" && development[p.Location] != "" {
			chain = development[p.Location]
			if p.scope != "runtime" {
				p.scope = "development"
			}
		}
		p.Location = strings.TrimSuffix(chain, p.Name+"/")
	}
}

// pnpm references an exact package key, possibly with peer suffixes.
// Older lockfiles use /name/version instead of name@version.
func pnpmID(key string) string {
	key, _, _ = strings.Cut(key, "(")
	name, version := splitID(key)
	return name + "@" + version
}

func (g *graph) pnpm(parent, project, name, version string, dev bool) {
	if !nodeName.MatchString(name) || strings.HasPrefix(version, "link:") {
		return
	}
	if project != "" && project != "." && (len(project) > 4096 || !localRow(project)) {
		return
	}
	version, _, _ = strings.Cut(version, "(")
	target := name + "@" + version
	if strings.Contains(version, "@") || strings.HasPrefix(version, "/") {
		target = pnpmID(version)
	}
	if project != "." && project != "" {
		name = project + "/" + name
	}
	g.link(parent, name, target, dev)
}
