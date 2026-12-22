package identity

import (
	"path"
	"regexp"
	"strings"
)

// Package keeps a public coordinate separate from optional local labels.
// Empty PublicName means "private" and Key alone, never a PURL, address,
// replacement or alias. Empty Version means no version evidence.
type Package struct {
	Key        PackageKey
	PublicName string
	Version    string
}

// Evidence is local input from a registry record for this installation.
// Source is the literal field read from that same installation. Never
// construct it from the package name, version or a registry default.
// Supply all matching records, including conflicts. A missing source, a
// redirect or an ambiguous association must never become a positive record.
type Evidence struct {
	Name, Version, Source string
}

var (
	npmName   = regexp.MustCompile("^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
	cargoName = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_-]*$")
	release   = regexp.MustCompile("^v?[0-9]+([.][0-9]+){1,3}([+-][A-Za-z0-9]+([.-][A-Za-z0-9]+)*)?$")
)

// NoNames reports the disclosure setting of the shared inventory policy.
func (p *Policy) NoNames() bool { return p == nil || p.opts.NoNames }

// Tool discloses a global package name and version only with matching local
// registry evidence for npm or Cargo. A manifest alone never suffices.
// The installation has a separate Instance key independent of package or version.
func (p *Policy) Tool(ecosystem, name, version string, records ...Evidence) (Package, error) {
	if !familyID.MatchString(ecosystem) || !validText(name, 214) || (version != "" && !validText(version, 128)) {
		return Package{}, errInvalid
	}
	key, err := p.derive("tool-package-v1", ecosystem, name)
	if err != nil {
		return Package{}, err
	}
	result := Package{Key: PackageKey(key)}
	if len(records) == 0 || !release.MatchString(version) {
		return result, nil
	}
	for _, record := range records {
		if record.Name != name || record.Version != version || !registrySource(ecosystem, name, version, record.Source) {
			return result, nil
		}
	}
	result.PublicName, result.Version = name, version
	return result, nil
}

// Match complete canonical source strings. No URL decoding, host suffixes,
// userinfo, query strings, mirrors or redirects. Never consult the network.
func registrySource(ecosystem, name, version, source string) bool {
	for part := range strings.SplitSeq(name, "/") {
		if keyLike.MatchString(strings.TrimPrefix(part, "@")) || ipLike.MatchString(strings.TrimPrefix(part, "@")) {
			return false
		}
	}
	switch ecosystem {
	case "npm":
		return npmName.MatchString(name) && !strings.Contains(name, "..") &&
			source == "https://registry.npmjs.org/"+name+"/-/"+path.Base(name)+"-"+version+".tgz"
	case "cargo":
		return cargoName.MatchString(name) && source == "registry+https://github.com/rust-lang/crates.io-index"
	}
	return false
}

// GoModule binds each dependency to the program instance. Pass only the
// actual module's Path and Version, never a local replacement, Settings or
// Main package path. Global tool coordinates still require Tool evidence.
func (p *Policy) GoModule(programKey InstanceKey, module, version string) (Package, error) {
	if !validKey(string(programKey)) || !validText(module, 1024) || (version != "" && !validText(version, 128)) {
		return Package{}, errInvalid
	}
	key, err := p.derive("go-module-v1", string(programKey), module)
	if err != nil {
		return Package{}, err
	}
	result := Package{Key: PackageKey(key)}
	if publicModules.allows(module) {
		result.PublicName = module
		if goVersion(version) {
			result.Version = version
		}
	}
	return result, nil
}
