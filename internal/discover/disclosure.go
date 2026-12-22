package discover

import (
	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/cms"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"regexp"
	"slices"
	"strings"
)

var packageRelease = regexp.MustCompile(`^([vV]?[0-9][A-Za-z0-9._+~-]*|dev-[a-zA-Z0-9._-]+)$`)
var pythonName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func ecosystem(format string) string {
	switch format {
	case "npm", "pnpm", "yarn", "bun":
		return "npm"
	case "pypi", "pipx":
		return "pypi"
	case "composer":
		return format
	}
	return ""
}
func packagePURL(eco, name, v string) string {
	var result string
	switch eco {
	case "npm":
		result = bom.NpmPurl(name, v)
	case "composer":
		namespace, project, _ := strings.Cut(strings.ToLower(name), "/")
		result = bom.Purl(eco, namespace, project, v, nil)
	case "pypi":
		result = bom.Purl(eco, "", name, v, nil)
	}
	return strings.ReplaceAll(result, "+", "%2B")
}

const extensionMarker = "hmac:"

// detect has checked the installation with cms.Decode. None of the fields
// can contain ':'. Keep the exact spelling and the WP place and form, even
// the empty form for themes. Shopware identifies a plugin by technical name
// across both custom and static directories.
func privateExtensionKey(names *identity.Policy, slot identity.SlotKey, app, system, kind, place, form, name string) (string, error) {
	found := name
	if system == cms.WordPress {
		found = place + ":" + form + ":" + name
	}
	local, err := names.Local(identity.Service, slot, "cms-ext-v1:"+app+":"+system+":"+kind+":"+found, identity.Sensitive)
	if err != nil {
		return "", invalid
	}
	key := extensionMarker + string(local.Key)
	if form == cms.FormFile {
		key += ".php"
	}
	return key, nil
}

// Project before bindCMS takes ownership of the evidence. A WP core can
// contain the extensions, or they can be direct children of the application.
func protectCMS(names *identity.Policy, slot identity.SlotKey, app string, components []bom.Component) error {
	prefix := "app:" + app + "/cms/"
	for i := range components {
		c := &components[i]
		if !strings.HasPrefix(c.BOMRef, prefix) {
			continue
		}
		if c.Type == "application" {
			if err := protectCMS(names, slot, app, c.Components); err != nil {
				return err
			}
			continue
		}
		props, ok := properties(*c)
		if !ok {
			return invalid
		}
		system, place := props[detect.PropCMS], props[detect.PropExtensionPlace]
		key, err := privateExtensionKey(names, slot, app, system, props[detect.PropExtensionKind], place, props[detect.PropExtensionForm], c.Name)
		if err != nil {
			return err
		}
		c.Name = key
		c.BOMRef = prefix + system + "/" + place + "/" + key
		c.Properties = slices.DeleteFunc(c.Properties, func(p bom.Property) bool { return p.Name == detect.PropComposerName })
		for j := range c.Properties {
			if c.Properties[j].Name == detect.PropExtensionKey {
				c.Properties[j].Value = key
			}
		}
	}
	bom.SortComponents(components)
	return nil
}

// Strip only the reserved marker for cms.Decode. Its existing checks for
// system, place, kind, form, .php, version and update class still apply.
func privateExtensionName(name, form string) (string, bool) {
	raw, ok := strings.CutPrefix(name, extensionMarker)
	if !ok {
		return "", false
	}
	digest := raw
	if form == cms.FormFile {
		digest, ok = strings.CutSuffix(raw, ".php")
	}
	return raw, ok && digestKey(digest)
}

// Legacy lockfiles use literal dependency coordinates in both the BOM
// and direct edges. In private mode rebuild both before writing anything.
// Do not carry plugin classes, installer names or dependency chains across.
func protectApplications(names *identity.Policy, apps []Application, l *list, inv *inventory) error {
	for i, app := range apps {
		root := &inv.Components[i]
		edges := map[string]string{}
		for j := range root.Components {
			child := &root.Components[j]
			format, _, ok := strings.Cut(strings.TrimPrefix(child.BOMRef, root.BOMRef+"/"), "/")
			eco := ecosystem(format)
			if !ok || eco == "" {
				continue
			}
			pkg, err := names.Tool(eco, child.Name, "")
			if err != nil {
				return invalid
			}
			props, ok := properties(*child)
			if !ok {
				return invalid
			}
			instance := props[detect.PropInstanceKey]
			if instance == "" {
				k, err := names.Instance("jslock", identity.Host, app.Dir, format)
				if err != nil {
					return invalid
				}
				instance = string(k)
			}
			next := bom.Component{Type: "library", Name: "private", BOMRef: root.BOMRef + "/" + format + "/" + instance + "/" + string(pkg.Key), Scope: child.Scope, Properties: []bom.Property{{Name: detect.PropInstanceKey, Value: instance}}}
			if contract.ValidPrivateVersion(child.Version) {
				next.Version = child.Version
			}
			if raw := props[detect.PropUnresolvedVersion]; contract.ValidPrivateVersion(raw) {
				next.Properties = append(next.Properties, bom.Property{Name: detect.PropUnresolvedVersion, Value: raw})
			}
			if identity.PublicPackage(eco, child.Name) {
				next.Name = child.Name
				next.Purl = packagePURL(eco, next.Name, next.Version)
			}
			edges[child.BOMRef] = next.BOMRef
			*child = next
		}
		for j, id := range l.Applications[i].Direct {
			next, ok := edges[id]
			if !ok {
				return invalid
			}
			l.Applications[i].Direct[j] = next
		}
		slices.Sort(l.Applications[i].Direct)
		bom.SortComponents(root.Components)
	}
	return nil
}

// PEP 440 permits epochs and local identifiers. A local identifier may
// contain an arbitrary label, so it is never disclosure evidence.
var pythonRelease = regexp.MustCompile("(?i)^v?([0-9]+!)?[0-9]+([.][0-9]+)*([-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?(-[0-9]+|[-_.]?(post|rev|r)[-_.]?[0-9]*)?([-_.]?dev[-_.]?[0-9]*)?([+][a-z0-9]+([-_.][a-z0-9]+)*)?$")

func packageVersion(eco, version string, hidden bool) bool {
	if hidden {
		return contract.ValidPrivateVersion(version)
	}
	if len(version) > 128 {
		return false
	}
	if eco == "pypi" {
		return pythonRelease.MatchString(version)
	}
	return packageRelease.MatchString(version)
}

func validPackage(c bom.Component, format, key string, hidden bool) bool {
	eco := ecosystem(format)
	if !digestKey(key) || len(c.Components) != 0 || len(c.Name) > 214 || eco == "" {
		return false
	}
	if c.Version != "" && !packageVersion(eco, c.Version, hidden) {
		return false
	}
	if c.Name == key {
		return !hidden && c.Type == "application" && c.Purl == ""
	}
	if c.Name == "private" && c.Purl == "" {
		return hidden
	}
	if hidden && !identity.PublicPackage(eco, c.Name) {
		return false
	}
	switch eco {
	case "npm":
		if !pkgToken.MatchString(c.Name) || strings.Contains(c.Name, "..") {
			return false
		}
	case "composer":
		if !cms.ComposerNamePattern.MatchString(strings.ToLower(c.Name)) {
			return false
		}
	case "pypi":
		if !pythonName.MatchString(c.Name) {
			return false
		}
	}
	return c.Purl == packagePURL(eco, c.Name, c.Version)
}

// Home tools outside the fixed list need a registry source. Only npm and
// Cargo can carry that evidence. The sender can check the permitted shape,
// not the original lockfile, which remains in the discovery process.
func allowedHomeTool(c bom.Component, eco, key string) bool {
	if c.Name == key && c.Purl == "" || identity.PublicPackage(eco, c.Name) {
		return true
	}
	if !toolRelease.MatchString(c.Version) {
		return false
	}
	switch eco {
	case "npm":
		if !publicToken.MatchString(c.Name) || strings.Contains(c.Name, "..") {
			return false
		}
		for _, part := range strings.Split(c.Name, "/") {
			if opaqueName.MatchString(strings.TrimPrefix(part, "@")) {
				return false
			}
		}
		return true
	case "cargo":
		return cargoToken.MatchString(c.Name) && !opaqueName.MatchString(c.Name)
	}
	return false
}
