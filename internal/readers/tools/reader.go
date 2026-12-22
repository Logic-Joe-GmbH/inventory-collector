package tools

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/gobin"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/jslock"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/pypi"
)

const manifest = 16 << 20

type inventory struct {
	in      contract.Input
	out     contract.Result
	seen    map[string]string
	eco     string
	primary bool
}

func combine(old, status string) string {
	switch {
	case status == "unreadable" || old == "unreadable":
		return "unreadable"
	case status == "truncated" || old == "truncated":
		return "truncated"
	case old == "absent":
		return status
	case status == "absent" || old == status:
		return old
	default:
		return "partial"
	}
}

func (inv *inventory) note(status string, skipped int) {
	r := &inv.out
	inv.primary = inv.primary || status == "read"
	r.Skipped += skipped
	r.Status = combine(r.Status, status)
	if r.Status == "unreadable" {
		r.Components = nil
		r.Unproven = nil
		r.Owners = nil
		r.ToolResults = nil
		return
	}
	local, ok := r.ToolResults[inv.eco]
	if !ok {
		r.ToolResults = nil
		return
	}
	local.Status = combine(local.Status, status)
	local.Skipped += skipped
	r.ToolResults[inv.eco] = local
}

func (inv *inventory) active() bool {
	if inv.out.Status == "unreadable" {
		return false
	}
	if !inv.in.Budget.Active() {
		inv.out.ToolResults = nil
		if inv.out.Status != "truncated" {
			inv.note("truncated", 1)
		}
		return false
	}
	return true
}

func (inv *inventory) failure(err error, listed bool) {
	var extra *fsaccess.Truncated
	switch {
	case errors.Is(err, contract.ErrNotExist):
		if listed {
			inv.note("partial", 1)
		}
	case errors.Is(err, contract.ErrBudget):
		inv.out.ToolResults = nil
		inv.note("truncated", 1)
	case errors.As(err, &extra):
		inv.note("truncated", max(1, extra.Count))
	case errors.Is(err, contract.ErrTooLarge):
		inv.note("truncated", 1)
	case listed && (errors.Is(err, fsaccess.ErrHardlink) || errors.Is(err, fsaccess.ErrNotRegular)):
		inv.note("partial", 1)
	default:
		inv.note("unreadable", 1)
	}
}

// No caller passes a home itself. Dynamic segments originate exclusively
// in the directory being listed, never inside a manifest.
func (inv *inventory) each(dir string, visit func(string)) {
	inv.list(dir, false, visit)
}

func (inv *inventory) list(dir string, listed bool, visit func(string)) {
	if !inv.active() {
		return
	}
	names, err := inv.in.Files.ReadDir(dir)
	if err != nil {
		inv.failure(err, listed)
		return
	}
	inv.note("read", 0)
	for _, name := range names {
		if !inv.active() {
			return
		}
		if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
			inv.note("partial", 1)
			continue
		}
		visit(name)
	}
}

// Package identity and provenance are separate. A registry record can
// disclose an unlisted name only for a personal install in open mode.
func (inv *inventory) packageAt(eco, location, place, name, version string, unresolved bool, evidence ...identity.Evidence) {
	instance, err := inv.in.Names.Instance("tools", inv.in.Slot, location)
	if err != nil {
		inv.note("partial", 1)
		return
	}
	pkg, err := inv.in.Names.Tool(eco, name, version, evidence...)
	if err != nil {
		inv.note("partial", 1)
		return
	}
	c := contract.Component{
		Type: "application", Name: string(pkg.Key),
		BOMRef: eco + "/" + string(instance) + "/" + string(pkg.Key),
		Properties: []contract.Property{
			{Name: "secmon:instance-key", Value: string(instance)},
			{Name: "secmon:install-place", Value: place},
		},
	}
	kind := eco
	switch eco {
	case "composer":
		version = strings.TrimPrefix(strings.TrimPrefix(version, "v"), "V")
	case "pnpm", "yarn", "bun":
		kind = "npm"
	}
	listed := identity.PublicPackage(kind, name)
	if inv.in.Names.NoNames() || listed || place == "system" || pkg.PublicName != "" {
		c = inv.in.ApplicationPackage(c, kind, name, version, listed, unresolved)
	} else {
		// In open mode a personal tool without evidence keeps its key.
		c.Version = version
	}
	// Tools allow only the instance and install place. Never drop an
	// unresolved-version marker to fit that shape. Check after disclosure,
	// which may already have withheld the version and its marker together.
	if len(c.Properties) != 2 || len(c.Version) > 64 {
		inv.note("partial", 1)
		return
	}
	if old, dup := inv.seen[c.BOMRef]; dup {
		if old != version {
			inv.note("partial", 1)
		}
		return
	}
	if !inv.in.Budget.Reserve(1024) {
		inv.out.ToolResults = nil
		inv.note("truncated", 1)
		return
	}
	inv.seen[c.BOMRef] = version
	inv.out.Components = append(inv.out.Components, c)
}

// Even two allowed paths can belong to distinct installations. Do not
// transfer a lock's evidence or a person's placement across a symlink.
func (inv *inventory) open(filename string, listed bool, parse func(contract.File)) bool {
	if !inv.active() {
		return false
	}
	opened := false
	err := inv.in.Files.WithFile(filename, contract.Limits{Read: manifest, Memory: manifest}, func(f contract.File) error {
		opened = true
		if f.Resolved() != filename {
			return contract.ErrDenied
		}
		if f.Info().Nlink > 1 {
			return fsaccess.ErrHardlink
		}
		parse(f)
		return nil
	})
	if err != nil {
		if listed && !opened && errors.Is(err, contract.ErrUnreadable) {
			inv.note("partial", 1)
		} else {
			inv.failure(err, listed)
		}
		return false
	}
	return true
}

func (inv *inventory) js(filename string, listed bool) jslock.Batch {
	var b jslock.Batch
	if !inv.open(filename, listed, func(f contract.File) {
		b = jslock.Parse(f, inv.in.Budget, path.Base(filename))
	}) {
		return jslock.Batch{}
	}
	inv.note(b.Status, b.Skipped)
	return b
}

func (inv *inventory) npm(dir, place string) {
	lock := inv.js(dir+"/.package-lock.json", false)
	records := map[string][]identity.Evidence{}
	// A structurally incomplete lock may have lost contradictory evidence.
	// Keep every surviving record, but never upgrade such a lock to public.
	for _, p := range lock.Entries {
		if !inv.active() {
			return
		}
		if lock.Status != "read" {
			p.Evidence = append(p.Evidence, identity.Evidence{})
		}
		records[p.Location] = p.Evidence
	}
	install := func(name string) {
		location := dir + "/" + name
		for _, p := range inv.js(location+"/package.json", true).Entries {
			if p.Name != name {
				inv.note("partial", 1)
				continue
			}
			inv.packageAt("npm", location, place, name, p.Version, p.Unresolved, records["node_modules/"+name]...)
		}
	}
	inv.each(dir, func(name string) {
		if strings.HasPrefix(name, ".") {
			return
		}
		if strings.HasPrefix(name, "@") {
			inv.each(dir+"/"+name, func(pkg string) {
				if !strings.HasPrefix(pkg, ".") {
					install(name + "/" + pkg)
				}
			})
			return
		}
		install(name)
	})
}

func (inv *inventory) lock(filename, eco string) {
	for _, p := range inv.js(filename, eco == "pnpm").Entries {
		if !inv.active() {
			return
		}
		location := path.Dir(filename) + "/node_modules/" + p.Name
		if eco == "pnpm" && p.Location != "" {
			// A dependency chain from the parser distinguishes parallel
			// installations. It is key material only, never opened.
			location = path.Join(path.Dir(filename), "node_modules", p.Location, p.Name)
		}
		if eco == "composer" {
			location = path.Dir(path.Dir(filename)) + "/" + p.Name
		}
		inv.packageAt(eco, location, "person", p.Name, p.Version, p.Unresolved)
	}
}

// pnpm 12 groups the actual installs below v11. Only follow the observed
// installation layout, never a path named inside the lockfile.
var pnpmInstall = regexp.MustCompile("^[a-f0-9]{2}-[a-f0-9]{16}-[0-9]{1,6}$")
var pnpmIndex = regexp.MustCompile("^[a-f0-9]{64}$")

func (inv *inventory) pnpm(dir string) {
	inv.each(dir, func(version string) {
		base := dir + "/" + version
		if version != "v11" {
			inv.lock(base+"/pnpm-lock.yaml", "pnpm")
			return
		}
		index, installs := false, false
		inv.list(base, true, func(id string) {
			// A full digest identifies an index entry. Never follow it.
			if pnpmIndex.MatchString(id) {
				index = true
				return
			}
			if !pnpmInstall.MatchString(id) {
				inv.note("partial", 1)
				return
			}
			installs = true
			inv.lock(base+"/"+id+"/pnpm-lock.yaml", "pnpm")
		})
		if index && !installs {
			inv.note("partial", 1)
		}
	})
}

var pythonDir = regexp.MustCompile("^python3[.][0-9]+t?$")

func (inv *inventory) pipx(dir, place string) {
	inv.each(dir, func(env string) {
		base := dir + "/" + env
		inv.list(base+"/lib", true, func(py string) {
			if !pythonDir.MatchString(py) {
				if strings.HasPrefix(py, "python3.") {
					inv.note("partial", 1)
				}
				return
			}
			site := base + "/lib/" + py + "/site-packages"
			inv.list(site, true, func(name string) {
				if !strings.HasSuffix(name, ".dist-info") {
					return
				}
				var b pypi.Batch
				if !inv.open(site+"/"+name+"/METADATA", true, func(f contract.File) {
					b = pypi.Parse(f, inv.in.Budget, "METADATA")
				}) {
					return
				}
				inv.note(b.Status, b.Skipped)
				for _, p := range b.Entries {
					inv.packageAt("pypi", base, place, p.Name, p.Version, p.Unresolved)
				}
			})
		})
	})
}

func (inv *inventory) goBin(dir string) {
	inv.each(dir, func(name string) {
		filename := dir + "/" + name
		var b contract.Result
		var info fsaccess.Info
		var resolved string
		var instance identity.InstanceKey
		err := inv.in.Files.WithFile(filename, contract.Limits{Read: 4 << 20, Memory: 64 << 10}, func(f contract.File) error {
			info, resolved = f.Info(), f.Resolved()
			if filename != resolved || info.Ino == 0 {
				return contract.ErrDenied
			}
			id, err := inv.in.Names.Instance("tools", inv.in.Slot, resolved)
			if err != nil {
				return contract.ErrUnreadable
			}
			instance = id
			b = gobin.Parse(inv.in, f, id, "person")
			return nil
		})
		if err != nil {
			if resolved == "" && errors.Is(err, contract.ErrUnreadable) {
				inv.note("partial", 1)
				return
			}
			inv.failure(err, true)
			return
		}
		inv.note(b.Status, b.Skipped)
		if b.Status == "unreadable" {
			return
		}
		if len(b.Components)+len(b.Unproven) > 0 {
			inv.out.Owners = append(inv.out.Owners, contract.Ownership{Device: info.Dev, Inode: info.Ino, Instance: instance})
		}
		// The package ownership question is per program. Keep every
		// module under that program even when several share one inode.
		if len(b.Components) > 0 {
			c := contract.Component{
				Type: "application", Name: "private", BOMRef: "go/" + string(instance),
				Components: b.Components,
				Properties: []contract.Property{
					{Name: "secmon:instance-key", Value: string(instance)},
					{Name: "secmon:install-place", Value: "person"},
				},
			}
			inv.out.Unproven = append(inv.out.Unproven, contract.UnprovenComponent{
				Component: c, Paths: []string{filename, resolved}, Device: info.Dev, Inode: info.Ino,
			})
		}
		inv.out.Unproven = append(inv.out.Unproven, b.Unproven...)
	})
}

func read(in contract.Input) contract.Result {
	inv := inventory{in: in, out: contract.Result{Status: "absent"}, seen: map[string]string{}}
	// The fixed installation path determines the target, even before a
	// manifest can be opened. npm, pnpm, yarn and bun share a PURL type.
	inv.out.ToolResults = make(map[string]contract.ToolResult)
	for _, eco := range []string{"npm", "pnpm", "yarn", "bun", "composer", "pipx", "go"} {
		inv.out.ToolResults[eco] = contract.ToolResult{Status: "absent"}
	}
	inv.eco = "npm"
	inv.npm("/usr/lib/node_modules", "system")
	inv.npm("/usr/local/lib/node_modules", "system")
	inv.eco = "pipx"
	inv.pipx("/opt/pipx/venvs", "system")
	for _, home := range in.Homes {
		if !inv.active() {
			break
		}
		inv.eco = "npm"
		nvm := home + "/.nvm/versions/node"
		inv.each(nvm, func(version string) {
			inv.npm(nvm+"/"+version+"/lib/node_modules", "person")
		})
		inv.npm(home+"/.npm-global/lib/node_modules", "person")
		inv.eco = "pnpm"
		inv.pnpm(home + "/.local/share/pnpm/global")
		inv.eco = "yarn"
		inv.lock(home+"/.config/yarn/global/yarn.lock", inv.eco)
		inv.eco = "bun"
		inv.lock(home+"/.bun/install/global/bun.lock", inv.eco)
		inv.lock(home+"/.bun/install/global/bun.lockb", inv.eco)
		inv.eco = "composer"
		inv.lock(home+"/.config/composer/vendor/composer/installed.json", inv.eco)
		inv.eco = "pipx"
		inv.pipx(home+"/.local/share/pipx/venvs", "person")
		inv.eco = "go"
		inv.goBin(home + "/go/bin")
		// The Cargo reader handles Rust tools in the separate tools:cargo slot.
	}
	if inv.active() && inv.primary {
		// Once the reader has a primary source and finished all fixed
		// paths, keep the existing read/0 for fully searched empty groups.
		for eco, result := range inv.out.ToolResults {
			if result.Status == "absent" {
				result.Status = "read"
				inv.out.ToolResults[eco] = result
			}
		}
	}
	slices.SortFunc(inv.out.Components, func(a, b contract.Component) int { return strings.Compare(a.BOMRef, b.BOMRef) })
	return inv.out
}
