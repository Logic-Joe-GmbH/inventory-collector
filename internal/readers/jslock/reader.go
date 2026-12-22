package jslock

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	maxFile    = 16 << 20
	maxEntries = 100_000
	maxDepth   = 32
	maxLine    = 64 << 10
)

// Package is local parser data, never an output component. Location identifies
// a lock entry, not a path to open. Only npm may use Evidence for disclosure.
type Package struct {
	Name, Version, Location string
	Kind, Installer         string
	Evidence                []identity.Evidence
	Dependencies            []string
	Unresolved              bool
	scope                   string // local evidence only, never part of identity
}

type Batch struct {
	Status  string
	Skipped int
	Entries []Package
}

var (
	nodeName = regexp.MustCompile("^(@[a-zA-Z0-9][a-zA-Z0-9._-]*/)?[a-zA-Z0-9][a-zA-Z0-9._-]*$")
	phpName  = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]*/[a-zA-Z0-9][a-zA-Z0-9._-]*$")
	version  = regexp.MustCompile("^([vV]?[0-9][a-zA-Z0-9._+-]*|dev-[a-zA-Z0-9._-]+)$")
)

func (b *Batch) gap(status string) {
	b.Skipped++
	if b.Status != "truncated" {
		b.Status = status
	}
}

func (b *Batch) add(m contract.Meter, p Package, composer bool) bool {
	if len(b.Entries) >= maxEntries || !m.Active() {
		b.gap("truncated")
		return false
	}
	if len(p.Name) > 214 || len(p.Version) > 128 || !version.MatchString(p.Version) ||
		(composer && !phpName.MatchString(p.Name)) || (!composer && !nodeName.MatchString(p.Name)) {
		b.gap("partial")
		return true
	}
	// The lease holds retained entries through the end of the invocation.
	if !m.Reserve(384 + int64(len(p.Location)+len(p.Name)+len(p.Version))) {
		b.gap("truncated")
		return false
	}
	b.Entries = append(b.Entries, p)
	return true
}

// Parse reads exactly one already-open manifest. No fallback to a registry,
// neighbouring file, command, or path mentioned inside the document.
func Parse(file contract.File, m contract.Meter, name string) Batch {
	if name == "bun.lockb" {
		return Batch{Status: "unsupported", Skipped: 1}
	}
	info := file.Info()
	if info.Nlink > 1 || info.Size < 0 {
		return Batch{Status: "unreadable", Skipped: 1}
	}
	if info.Size > maxFile || !m.Reserve(info.Size*3+4096) {
		return Batch{Status: "truncated", Skipped: 1}
	}
	defer m.Release(info.Size*3 + 4096)
	data, err := contract.ReadAll(file, maxFile)
	if errors.Is(err, contract.ErrBudget) || errors.Is(err, contract.ErrTooLarge) {
		return Batch{Status: "truncated", Skipped: 1}
	}
	if err != nil {
		return Batch{Status: "unreadable", Skipped: 1}
	}
	if len(data) == 0 || !utf8.Valid(data) {
		return Batch{Status: "partial", Skipped: 1}
	}
	switch name {
	case "yarn.lock", "pnpm-lock.yaml":
		return textLock(m, string(data), name == "yarn.lock")
	case "bun.lock", "composer.lock", "installed.json", "package.json", "package-lock.json", ".package-lock.json":
		return jsonLock(m, data, name)
	default:
		return Batch{Status: "unsupported", Skipped: 1}
	}
}

func ecosystem(name string) string {
	switch name {
	case "composer.lock", "installed.json":
		return "composer"
	case "pnpm-lock.yaml":
		return "pnpm"
	case "yarn.lock":
		return "yarn"
	case "bun.lock", "bun.lockb":
		return "bun"
	default:
		return "npm"
	}
}

// Component is the sole disclosure boundary for JS and Composer entries.
// In particular an installer name is local metadata, not registry proof.
func Component(in contract.Input, p Package, eco, location, place string) (contract.Component, bool) {
	pkg, err := in.Names.Tool(eco, p.Name, p.Version, p.Evidence...)
	if err != nil {
		return contract.Component{}, false
	}
	family := "jslock"
	if place != "" {
		family = "tools"
	}
	instance, err := in.Names.Instance(family, in.Slot, location)
	if err != nil {
		return contract.Component{}, false
	}
	c := contract.Component{
		Type: "library", Name: string(pkg.Key),
		BOMRef:     eco + "/" + string(instance) + "/" + string(pkg.Key),
		Properties: []contract.Property{{Name: "secmon:instance-key", Value: string(instance)}},
	}
	if place == "" {
		kind := "npm"
		if eco == "composer" {
			kind = "composer"
			p.Version = strings.TrimPrefix(strings.TrimPrefix(p.Version, "v"), "V")
			// Only the two bundle types needed for Ibexa derivation.
			// Installer names and arbitrary Composer types stay local.
			if !in.Names.NoNames() && (p.Kind == "ibexa-bundle" || p.Kind == "ezplatform-bundle") {
				c.Properties = append(c.Properties, contract.Property{Name: "secmon:composer-type", Value: p.Kind})
			}
		}
		if p.scope == "development" {
			c.Scope = "excluded"
			marker := "cdx:npm:package:development"
			if kind == "composer" {
				marker = "cdx:composer:package:isDevRequirement"
			}
			c.Properties = append(c.Properties, contract.Property{Name: marker, Value: "true"})
		}
		return in.ApplicationPackage(c, kind, p.Name, p.Version, identity.PublicPackage(kind, p.Name), p.Unresolved), true
	}
	c.Type = "application"
	c.Properties = append(c.Properties, contract.Property{Name: "secmon:install-place", Value: place})
	if pkg.PublicName != "" && pkg.Version != "" {
		c.Name, c.Version = pkg.PublicName, pkg.Version
		c.Purl = "pkg:npm/" + strings.ReplaceAll(c.Name, "@", "%40") + "@" + strings.ReplaceAll(c.Version, "+", "%2B")
	}
	return c, true
}

func read(in contract.Input) contract.Result {
	if in.Application == "" {
		return contract.Result{Status: "not_collected"}
	}
	out := contract.Result{Status: "absent"}
	type installation struct {
		pkg Package
		eco string
	}
	seen := map[string]installation{}
	// Installation manifests are fallbacks, including when detect owns the lock.
	present := map[string]bool{}
	for _, name := range in.Covered {
		present[name] = true
	}
	for _, pattern := range Slot().Files {
		rel := strings.TrimPrefix(pattern, "@app/")
		if present[rel] || rel == "node_modules/.package-lock.json" && present["package-lock.json"] ||
			rel == "vendor/composer/installed.json" && present["composer.lock"] {
			continue
		}
		if !in.Budget.Active() {
			out.Status = "truncated"
			out.Skipped++
			break
		}
		file := in.Application + strings.TrimPrefix(pattern, "@app")
		name := path.Base(file)
		var b Batch
		var resolved string
		err := in.Files.WithFile(file, contract.Limits{Read: maxFile, Memory: maxFile}, func(f contract.File) error {
			resolved = f.Resolved()
			if resolved != file {
				return contract.ErrDenied
			}
			b = Parse(f, in.Budget, name)
			return nil
		})
		if errors.Is(err, contract.ErrNotExist) {
			continue
		}
		if errors.Is(err, contract.ErrTooLarge) || errors.Is(err, contract.ErrBudget) {
			b = Batch{Status: "truncated", Skipped: 1}
		} else if err != nil || b.Status == "unreadable" {
			return contract.Result{Status: "unreadable", Skipped: out.Skipped + 1}
		}
		present[rel] = true
		out.Skipped += b.Skipped
		switch {
		case out.Status == "truncated" || b.Status == "truncated":
			out.Status = "truncated"
		case out.Status == "absent":
			out.Status = b.Status
		case out.Status != b.Status:
			out.Status = "partial"
		}
		for _, p := range b.Entries {
			if !in.Budget.Reserve(768) {
				out.Status = "truncated"
				out.Skipped++
				return out
			}
			location := resolved
			eco := ecosystem(name)
			if eco == "npm" {
				location = path.Join(in.Application, p.Location)
			} else {
				location = path.Join(location, p.Location, p.Name)
			}
			if old, duplicate := seen[location]; duplicate {
				if old.pkg.Version != p.Version || old.pkg.Name != p.Name {
					// No version-independent way to tell these entries apart.
					seen[location] = installation{}
					out.Skipped++
					if out.Status != "truncated" {
						out.Status = "partial"
					}
					continue
				}
				if old.pkg.scope == "runtime" || p.scope == "runtime" {
					old.pkg.scope = "runtime"
				} else if old.pkg.scope != p.scope {
					old.pkg.scope = ""
				}
				if old.pkg.Kind != p.Kind {
					old.pkg.Kind = ""
				}
				old.pkg.Evidence = append(old.pkg.Evidence, p.Evidence...)
				old.pkg.Unresolved = old.pkg.Unresolved || p.Unresolved
				seen[location] = old
			} else {
				seen[location] = installation{p, eco}
			}
		}
	}
	for _, location := range keys(seen) {
		if !in.Budget.Active() {
			out.Status = "truncated"
			out.Skipped++
			break
		}
		entry := seen[location]
		if entry.pkg.Name == "" {
			continue
		}
		c, ok := Component(in, entry.pkg, entry.eco, location, "")
		if !ok {
			out.Skipped++
			if out.Status != "truncated" {
				out.Status = "partial"
			}
			continue
		}
		out.Components = append(out.Components, c)
	}
	slices.SortFunc(out.Components, func(a, b contract.Component) int { return strings.Compare(a.BOMRef, b.BOMRef) })
	return out
}
