package identity

import "regexp"

var mavenID = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_-]{0,99}([.][A-Za-z0-9_-]{1,100})*$")

// Maven authorizes a validated package coordinate or a manifest hint.
// The latter has no group and never acquires a package URL. Keep distinct
// components in a shaded archive separate even if every name is hidden.
func (p *Policy) Maven(archive InstanceKey, group, name string, outer bool) (Package, error) {
	if !validKey(string(archive)) || len(group)+len(name) > 400 ||
		!mavenID.MatchString(name) || group != "" && !mavenID.MatchString(group) {
		return Package{}, errInvalid
	}
	key, err := p.derive("maven-package-v1", string(archive), group, name)
	if err != nil {
		return Package{}, err
	}
	pkg := Package{Key: PackageKey(key)}
	if !p.opts.NoNames || !outer && PublicPackage("maven", group) {
		pkg.PublicName = name
	}
	return pkg, nil
}
