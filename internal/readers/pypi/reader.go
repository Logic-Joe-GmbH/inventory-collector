package pypi

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

var pythonDir = regexp.MustCompile("^python3[.][0-9]+t?$")

type inventory struct {
	in   contract.Input
	out  contract.Result
	seen map[coordinate]*proof
}

func (inv *inventory) note(status string, skipped int) {
	r := &inv.out
	r.Skipped += skipped
	switch {
	case status == "unreadable" || r.Status == "unreadable":
		r.Components = nil
		r.Status = "unreadable"
	case status == "truncated" || r.Status == "truncated":
		r.Status = "truncated"
	case r.Status == "absent":
		r.Status = status
	case r.Status != status:
		r.Status = "partial"
	}
}

func (inv *inventory) active() bool {
	if inv.out.Status == "unreadable" {
		return false
	}
	if !inv.in.Budget.Active() {
		if inv.out.Status != "truncated" {
			inv.note("truncated", 1)
		}
		return false
	}
	return true
}

func (inv *inventory) failure(err error, listed bool) {
	switch {
	case errors.Is(err, contract.ErrNotExist):
		if listed {
			inv.note("partial", 1)
		}
	case errors.Is(err, contract.ErrBudget), errors.Is(err, contract.ErrTooLarge):
		inv.note("truncated", 1)
	case listed && (errors.Is(err, fsaccess.ErrHardlink) || errors.Is(err, fsaccess.ErrNotRegular)):
		inv.note("partial", 1)
	default:
		inv.note("unreadable", 1)
	}
}

func (inv *inventory) list(dir string) []string {
	if !inv.active() {
		return nil
	}
	names, err := inv.in.Files.ReadDir(dir)
	if err != nil {
		inv.failure(err, false)
		return nil
	}
	return names
}

// The installation key uses the environment, not the version-bearing
// dist-info directory. METADATA alone gives no public evidence for tools.
func Component(in contract.Input, p Package, location, place string) (contract.Component, bool) {
	family := "pypi"
	if place != "" {
		family = "tools"
	}
	id, err := in.Names.Instance(family, in.Slot, location)
	if err != nil {
		return contract.Component{}, false
	}
	pkg, err := in.Names.Tool("pypi", p.Name, p.Version)
	if err != nil {
		return contract.Component{}, false
	}
	c := contract.Component{Type: "library", Name: string(pkg.Key), BOMRef: "pypi/" + string(id) + "/" + string(pkg.Key),
		Properties: []contract.Property{{Name: "secmon:instance-key", Value: string(id)}}}
	if place == "" {
		return in.ApplicationPackage(c, "pypi", p.Name, p.Version, identity.PublicPackage("pypi", p.Name), p.Unresolved), true
	}
	c.Type = "application"
	c.Properties = append(c.Properties, contract.Property{Name: "secmon:install-place", Value: place})
	return c, true
}

func (inv *inventory) file(filename string, listed bool) {
	if !inv.active() {
		return
	}
	var b Batch
	var location string
	name := path.Base(filename)
	err := inv.in.Files.WithFile(filename, contract.Limits{Read: maxFile, Memory: maxFile}, func(f contract.File) error {
		location = f.Resolved()
		if location != filename && !listed {
			return contract.ErrDenied
		}
		if name == "METADATA" {
			location = path.Dir(path.Dir(location))
		}
		b = Parse(f, inv.in.Budget, name)
		return nil
	})
	if err != nil {
		if listed && location == "" && errors.Is(err, contract.ErrUnreadable) {
			inv.note("partial", 1)
		} else {
			inv.failure(err, listed)
		}
		return
	}
	inv.note(b.Status, b.Skipped)
	for i, p := range b.Entries {
		if !inv.in.Budget.Reserve(768) {
			inv.note("truncated", 1)
			return
		}
		key := coordinate{p.Name, p.Version}
		e := inv.seen[key]
		if e == nil {
			e = &proof{}
			inv.seen[key] = e
		}
		e.unresolved = e.unresolved || p.Unresolved
		if name == "METADATA" {
			e.sites = append(e.sites, location)
			continue
		}
		if e.manifest == "" || location < e.manifest {
			e.manifest = location
		}
		switch b.scopes[i] {
		case "runtime":
			e.scope = "runtime"
		case "development":
			if e.scope == "" {
				e.scope = "development"
			}
		default:
			if e.scope != "runtime" {
				e.scope = "unknown"
			}
		}
	}
}

// A manifest describes a logical installation. Installed metadata is
// stronger location evidence. Keep every distinct real environment.
type coordinate struct{ name, version string }

type proof struct {
	manifest, scope string
	sites           []string
	unresolved      bool
}

func (inv *inventory) project() {
	if !inv.active() {
		return
	}
	type installation struct{ name, location string }
	versions := map[installation]string{}
	declared := map[string]string{}
	for key, e := range inv.seen {
		if !inv.active() {
			return
		}
		if e.manifest != "" {
			if old := declared[key.name]; old != "" && old != key.version {
				inv.note("partial", 1)
			}
			declared[key.name] = key.version
		}
		if len(e.sites) == 0 {
			e.sites = []string{e.manifest}
		}
		for _, location := range e.sites {
			id := installation{key.name, location}
			if old, exists := versions[id]; exists && old != key.version {
				// Contradictory claims for the same location cannot be
				// distinguished with a durable, version-free key.
				versions[id] = ""
				inv.note("partial", 1)
				continue
			}
			versions[id] = key.version
		}
	}
	for id, version := range versions {
		if !inv.active() {
			return
		}
		if version == "" {
			continue
		}
		e := inv.seen[coordinate{id.name, version}]
		if e.manifest == "" && declared[id.name] != "" {
			inv.note("partial", 1)
		}
		c, ok := Component(inv.in, Package{id.name, version, e.unresolved}, id.location, "")
		if !ok {
			inv.note("partial", 1)
			continue
		}
		if e.scope == "development" {
			c.Scope = "excluded"
		}
		inv.out.Components = append(inv.out.Components, c)
	}
}

func read(in contract.Input) contract.Result {
	if in.Application == "" {
		return contract.Result{Status: "not_collected"}
	}
	inv := inventory{in: in, out: contract.Result{Status: "absent"}, seen: map[coordinate]*proof{}}
	for _, name := range []string{"poetry.lock", "uv.lock", "Pipfile.lock"} {
		inv.file(in.Application+"/"+name, false)
	}
	for _, name := range inv.list(in.Application) {
		if !inv.active() {
			break
		}
		if ok, _ := path.Match("requirements*.txt", name); ok {
			inv.file(in.Application+"/"+name, true)
		}
	}
	for _, env := range []string{".venv", "venv"} {
		lib := in.Application + "/" + env + "/lib"
		for _, py := range inv.list(lib) {
			if !inv.active() {
				break
			}
			if !pythonDir.MatchString(py) {
				if strings.HasPrefix(py, "python3.") {
					inv.note("partial", 1)
				}
				continue
			}
			site := lib + "/" + py + "/site-packages"
			for _, name := range inv.list(site) {
				if !inv.active() {
					break
				}
				if ok, _ := path.Match("*.dist-info", name); ok {
					inv.file(site+"/"+name+"/METADATA", true)
				}
			}
		}
	}
	inv.project()
	slices.SortFunc(inv.out.Components, func(a, b contract.Component) int { return strings.Compare(a.BOMRef, b.BOMRef) })
	return inv.out
}
