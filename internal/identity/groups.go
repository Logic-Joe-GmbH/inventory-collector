package identity

import "strings"

func groupIndex(data string) map[string]bool {
	groups := map[string]bool{}
	for group := range strings.FieldsSeq(data) {
		groups[group] = true
	}
	return groups
}

var publicPackages = map[string]map[string]bool{
	"npm":      groupIndex(npmNames),
	"pypi":     groupIndex(pypiNames),
	"composer": groupIndex(composerNames),
	"cargo":    groupIndex(cargoNames),
	"maven":    groupIndex(mavenNames),
}

// PublicPackage accepts canonical full package names (including npm scope
// and Composer vendor). Maven uses the exact groupId and Go the module path.
// Normalize PyPI names before calling. Unknown ecosystems fail closed.
func PublicPackage(ecosystem, name string) bool {
	switch ecosystem {
	case "golang", "go":
		return publicModules.allows(name)
	case "crates.io":
		ecosystem = "cargo"
	}
	return publicPackages[ecosystem][name]
}
