package detect

import (
	"encoding/json"
	"errors"
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/cms"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

const (
	maxLockfileBytes   = 50 << 20
	maxLockfileEntries = 100_000
)

// Results of reading one lockfile, as sent in the property of the application.
const (
	lockRead        = StatusRead
	lockMissing     = StatusAbsent
	lockInvalid     = StatusInvalid
	lockUnsupported = StatusUnsupported
	lockTooLarge    = StatusTooLarge
	lockUnreadable  = StatusUnreadable
)

// dependency is one locked package of an application.
type dependency struct {
	Name, Version, Purl string
	// Scope is runtime, development or unknown.
	Scope  string
	Direct bool
	// Unresolved: the package comes from a branch, a repository or an address,
	// not from a registry. Its version is not a release; the package URL has none.
	Unresolved bool
	// Local place until keyed by discovery. Duplicate requires a distinct BOM reference.
	InstanceKey string
	Duplicate   bool
	// Of Composer: the type of the package unless it is library (the default), extra.installer-name
	// and extra.shopware-plugin-class, each only in its form. The platform tells extensions and
	// cores of a CMS by them.
	ComposerType, InstallerName, PluginClass string
}

type lockResult struct {
	Status       string
	Dependencies []dependency
	// DirectKnown: the lockfile tells direct from transitive dependencies.
	DirectKnown bool
	Skipped     int
}

type lockError string

func (e lockError) Error() string { return string(e) }

func failed(status string) lockResult { return lockResult{Status: status} }

// readLockfile reads the one lockfile of a kind. Errors never carry content of the file.
func readLockfile(files fsaccess.FS, kind, path string, separate bool) lockResult {
	data, err := fsaccess.ReadLimited(files, path, maxLockfileBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return failed(lockMissing)
	case err != nil && strings.Contains(err.Error(), "larger than"):
		return failed(lockTooLarge)
	case err != nil:
		return failed(lockUnreadable)
	}
	var result lockResult
	switch kind {
	case "composer":
		result = parseComposerLock(data)
	case "npm":
		result = npmLock(data, separate)
	case "pnpm":
		result = pnpmLock(data, separate)
	default:
		return failed(lockUnsupported)
	}
	if result.Status != lockRead && result.Status != StatusPartial {
		return failed(result.Status)
	}
	if len(result.Dependencies) > maxLockfileEntries {
		return failed(lockTooLarge)
	}
	for _, dep := range result.Dependencies {
		if !bom.Usable(dep.Name, bom.MaxText) || (!bom.Usable(dep.Version, bom.MaxText) && !(dep.Unresolved && dep.Version == "")) ||
			len(dep.Purl) > bom.MaxPurl || len(dep.InstanceKey) > bom.MaxText || bom.Text(dep.InstanceKey) != dep.InstanceKey {
			return failed(lockInvalid)
		}
	}
	return result
}

// Key every non-default location before building references or direct edges.
// Even one ambiguous installation prevents a complete target.
func keyInstallations(result lockResult, kind string, derive func(string, string) (string, error)) lockResult {
	counts := map[string]int{}
	seen := map[string]bool{}
	retained := make([]dependency, 0, len(result.Dependencies))
	for _, dep := range result.Dependencies {
		if dep.InstanceKey != "" {
			if derive == nil {
				// A direct reader cannot derive keys. Leave out only this
				// installation, before forming references and direct edges.
				result.Skipped++
				continue
			}
			key, err := derive(kind, dep.InstanceKey)
			if err != nil || key == "" {
				return failed(lockInvalid)
			}
			dep.InstanceKey = key
		}
		id := dep.Name + "\x00" + dep.InstanceKey
		if seen[id] {
			return failed(lockInvalid)
		}
		seen[id] = true
		counts[dep.Name+"@"+dep.Version]++
		retained = append(retained, dep)
	}
	result.Dependencies = retained
	if result.Skipped > 0 {
		result.Status = StatusPartial
		result.DirectKnown = len(retained) > 0
	}
	for i := range result.Dependencies {
		dep := &result.Dependencies[i]
		dep.Duplicate = dep.InstanceKey != "" && counts[dep.Name+"@"+dep.Version] > 1
	}
	return result
}

// widerScope: needed at runtime anywhere wins over development; unclear stays unclear.
func widerScope(a, b string) string {
	if a == "runtime" || b == "runtime" {
		return "runtime"
	}
	if a == "unknown" || b == "unknown" {
		return "unknown"
	}
	return "development"
}

// --- composer.lock ---

var (
	composerName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9_.-]*[a-z0-9])?/[a-z0-9]([a-z0-9_.-]*[a-z0-9])?$`)
	composerBranch = regexp.MustCompile(`(?i)^dev-|-dev$`)
)

var (
	composerType = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	pluginClass  = regexp.MustCompile(`^\\?[A-Za-z_][A-Za-z0-9_]*(\\[A-Za-z_][A-Za-z0-9_]*)*$`)
)

type composerPackage struct {
	Name    string          `json:"name"`
	Version string          `json:"version"`
	Type    json.RawMessage `json:"type"`
	Extra   json.RawMessage `json:"extra"`
}

// composerFacts: the type, installer-name and shopware-plugin-class of a package, each only in
// its form; anything else is left out, never the whole lockfile.
func composerFacts(entry composerPackage) (kind, installer, class string) {
	var text string
	if json.Unmarshal(entry.Type, &text) == nil && text != "library" && composerType.MatchString(text) {
		kind = text
	}
	var extra map[string]json.RawMessage
	if json.Unmarshal(entry.Extra, &extra) != nil {
		return kind, "", ""
	}
	if json.Unmarshal(extra["installer-name"], &text) == nil && cms.NamePattern.MatchString(text) {
		installer = text
	}
	if json.Unmarshal(extra["shopware-plugin-class"], &text) == nil && len(text) <= 200 && pluginClass.MatchString(text) {
		class = text
	}
	return kind, installer, class
}

func parseComposerLock(data []byte) lockResult {
	var lock struct {
		Packages    *[]composerPackage `json:"packages"`
		PackagesDev []composerPackage  `json:"packages-dev"`
	}
	if json.Unmarshal(data, &lock) != nil || lock.Packages == nil {
		return failed(lockInvalid)
	}
	result := lockResult{Status: lockRead}
	seen := map[string]bool{}
	add := func(entry composerPackage, scope string) bool {
		rawName, rawVersion := entry.Name, entry.Version
		name := strings.ToLower(rawName)
		if !composerName.MatchString(name) || rawVersion == "" || seen[name] {
			return false
		}
		seen[name] = true
		version := rawVersion
		// Composer writes tags as they are (v5.4.19); the version has no prefix.
		if len(version) > 1 && (version[0] == 'v' || version[0] == 'V') && version[1] >= '0' && version[1] <= '9' {
			version = version[1:]
		}
		dep := dependency{Name: rawName, Version: version, Scope: scope}
		dep.ComposerType, dep.InstallerName, dep.PluginClass = composerFacts(entry)
		vendor, project, _ := strings.Cut(name, "/")
		if composerBranch.MatchString(version) {
			// A branch names a moving state, not a release: the package URL carries
			// no version, and the branch stays visible as what the lockfile declares.
			// The address of the repository is not sent.
			dep.Purl = bom.Purl("composer", vendor, project, "", nil)
		} else {
			dep.Purl = bom.Purl("composer", vendor, project, version, nil)
		}
		result.Dependencies = append(result.Dependencies, dep)
		return true
	}
	for _, entry := range *lock.Packages {
		if !add(entry, "runtime") {
			return failed(lockInvalid)
		}
	}
	for _, entry := range lock.PackagesDev {
		if !add(entry, "development") {
			return failed(lockInvalid)
		}
	}
	return result
}

// --- package-lock.json ---

const nodeModules = "node_modules/"

// A registry serves a tarball below "/-/" (npm, GitLab, Artifactory) or, at
// GitHub Packages, below "/download/". Everything else is a repository, a file
// or an address someone points to: its version is not a release of a registry.
var (
	registryTarball = regexp.MustCompile(`(?i)^https?://[^?#]+/-/(@[^/]+/)?[^/]+\.tgz`)
	githubPackages  = regexp.MustCompile(`(?i)^https?://npm\.pkg\.github\.com/download/`)
)

func isNpmRegistry(resolved *string) bool {
	return resolved == nil || registryTarball.MatchString(*resolved) || githubPackages.MatchString(*resolved)
}

type npmEntry struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Resolved             *string           `json:"resolved"`
	Link                 bool              `json:"link"`
	Dev                  bool              `json:"dev"`
	DevOptional          bool              `json:"devOptional"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

// npmPlace writes where an installation lies as a chain:
// "node_modules/a/node_modules/b" → "a>b", "packages/shop/node_modules/b" → "packages/shop>b".
func npmPlace(path string) []string {
	var chain []string
	for _, part := range strings.Split(path, nodeModules) {
		if part = strings.TrimSuffix(part, "/"); part != "" {
			chain = append(chain, part)
		}
	}
	return chain
}

// shorterChain: the shorter chain wins, among equally long ones the alphabetically first.
func shorterChain(a, b []string) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return strings.Join(a, ">") < strings.Join(b, ">")
}

func parseNpmLock(data []byte) lockResult {
	return npmLock(data, false)
}

func npmLock(data []byte, separate bool) lockResult {
	var lock struct {
		LockfileVersion int                 `json:"lockfileVersion"`
		Packages        map[string]npmEntry `json:"packages"`
	}
	if json.Unmarshal(data, &lock) != nil {
		return failed(lockInvalid)
	}
	if lock.LockfileVersion != 2 && lock.LockfileVersion != 3 {
		return failed(lockUnsupported)
	}
	if _, ok := lock.Packages[""]; !ok {
		return failed(lockInvalid)
	}
	if len(lock.Packages) > maxLockfileEntries {
		return failed(lockTooLarge)
	}
	paths := make([]string, 0, len(lock.Packages))
	for path := range lock.Packages {
		paths = append(paths, path)
	}
	sort.Strings(paths)

	// Direct: what the root or a workspace member declares, resolved like Node
	// does, from the nearest node_modules upwards.
	direct := map[string]bool{}
	for _, project := range paths {
		if strings.Contains(project, nodeModules) {
			continue
		}
		entry := lock.Packages[project]
		for _, group := range []map[string]string{entry.Dependencies, entry.DevDependencies, entry.OptionalDependencies, entry.PeerDependencies} {
			for name := range group {
				for directory := project; ; {
					path := nodeModules + name
					if directory != "" {
						path = directory + "/" + path
					}
					if _, ok := lock.Packages[path]; ok {
						direct[path] = true
						break
					}
					if directory == "" {
						break
					}
					if index := strings.LastIndex(directory, "/"); index >= 0 {
						directory = directory[:index]
					} else {
						directory = ""
					}
				}
			}
		}
	}

	// Only the historical projection coalesces equal releases. Discovery
	// must retain every installation until its place has been keyed.
	result := lockResult{Status: lockRead, DirectKnown: true}
	byIdentity := map[string]int{}
	places := map[string][]string{}
	for _, path := range paths {
		index := strings.LastIndex(path, nodeModules)
		if index < 0 {
			continue
		}
		entry := lock.Packages[path]
		if entry.Link {
			continue // a link to a project of the workspace, not a component
		}
		name := entry.Name
		if name == "" {
			name = path[index+len(nodeModules):]
		}
		if name == "" || entry.Version == "" {
			return failed(lockInvalid)
		}
		scope := "runtime"
		if entry.Dev {
			scope = "development"
		} else if entry.DevOptional {
			scope = "unknown"
		}
		place := npmPlace(path)
		identity := name + "@" + entry.Version
		if separate {
			if strings.Contains(path, ">") || index > 0 && path[index-1] != '/' || len(place) == 0 {
				return failed(lockInvalid)
			}
			identity = path
		}
		if existing, ok := byIdentity[identity]; ok {
			dep := &result.Dependencies[existing]
			dep.Direct = dep.Direct || direct[path]
			dep.Scope = widerScope(dep.Scope, scope)
			if shorterChain(place, places[identity]) {
				places[identity] = place
			}
			continue
		}
		dep := dependency{Name: name, Version: entry.Version, Scope: scope, Direct: direct[path]}
		if isNpmRegistry(entry.Resolved) {
			dep.Purl = bom.NpmPurl(name, entry.Version)
		} else {
			// The address it comes from is not sent.
			dep.Purl = bom.NpmPurl(name, "")
			dep.Unresolved = true
		}
		byIdentity[identity] = len(result.Dependencies)
		places[identity] = place
		result.Dependencies = append(result.Dependencies, dep)
	}
	for identity, index := range byIdentity {
		// The place is the key, never the version; the usual place has none.
		if place := strings.Join(places[identity], ">"); place != result.Dependencies[index].Name {
			result.Dependencies[index].InstanceKey = place
		}
	}
	return result
}

// --- pnpm-lock.yaml ---

type pnpmKey struct{ name, version, packageKey string }

// parsePnpmKey: "@scope/name@1.2.3(peer@1.0.0)" → name, version, key without peers.
func parsePnpmKey(key string) (pnpmKey, bool) {
	packageKey := key
	if peers := strings.Index(key, "("); peers >= 0 {
		packageKey = key[:peers]
	}
	if len(packageKey) < 3 {
		return pnpmKey{}, false
	}
	at := strings.Index(packageKey[1:], "@")
	if at < 0 || at+2 >= len(packageKey) {
		return pnpmKey{}, false
	}
	return pnpmKey{name: packageKey[:at+1], version: packageKey[at+2:], packageKey: packageKey}, true
}

// Importer paths can contain several directories. Keep the existing
// project>link encoding injective and reject non-canonical path components.
func pnpmImporter(project string) bool {
	if project == "." {
		return true
	}
	if len(project) > bom.MaxText || strings.ContainsAny(project, ">\\") {
		return false
	}
	for part := range strings.SplitSeq(project, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

var workspaceLink = regexp.MustCompile(`^(link|workspace):`)

func parsePnpmLock(data []byte) lockResult {
	return pnpmLock(data, false)
}

func pnpmLock(data []byte, separate bool) lockResult {
	documents, err := parseYAMLDocuments(data)
	if err != nil || len(documents) == 0 {
		return failed(lockInvalid)
	}
	var own []*yamlNode
	for _, document := range documents {
		if !isPackageManagerDocument(document) {
			own = append(own, document)
		}
	}
	if len(own) != 1 {
		return failed(lockInvalid)
	}
	lock := own[0]
	version := lock.child("lockfileVersion")
	if version == nil {
		return failed(lockInvalid)
	}
	if major, _, _ := strings.Cut(version.scalar, "."); major != "9" {
		return failed(lockUnsupported)
	}
	importers := lock.child("importers")
	if importers == nil || !separate && importers.opaque || separate && !importers.mapping() {
		return failed(lockInvalid)
	}
	packages, snapshots := lock.child("packages"), lock.child("snapshots")
	if packages == nil {
		packages = &yamlNode{children: map[string]*yamlNode{}}
	}
	if snapshots == nil {
		snapshots = &yamlNode{children: map[string]*yamlNode{}}
	}
	if separate && (!packages.mapping() || !snapshots.mapping()) || !separate && (packages.opaque || snapshots.opaque) ||
		len(packages.keys) > maxLockfileEntries || len(snapshots.keys) > maxLockfileEntries {
		return failed(lockInvalid)
	}
	// An alias (alias: real-name@1.0.0) carries the full key as its version.
	snapshotKey := func(name, version string) (string, bool) {
		if workspaceLink.MatchString(version) {
			return "", false
		}
		own := name + "@" + version
		if snapshots.child(own) == nil && snapshots.child(version) != nil {
			return version, true
		}
		return own, true
	}

	locations := map[string]map[string]bool{}
	links := map[string]string{}
	direct := map[string]bool{}
	var runtimeRoots, developmentRoots []string
	for _, project := range importers.keys {
		entry := importers.child(project)
		if separate && (!entry.mapping() || !pnpmImporter(project)) {
			return failed(lockInvalid)
		}
		for _, group := range []struct {
			name  string
			roots *[]string
		}{{"dependencies", &runtimeRoots}, {"optionalDependencies", &runtimeRoots}, {"devDependencies", &developmentRoots}} {
			deps := entry.child(group.name)
			if deps == nil {
				continue
			}
			if separate && !deps.mapping() {
				return failed(lockInvalid)
			}
			for _, name := range deps.keys {
				reference := deps.child(name).child("version")
				if reference == nil || separate && (reference.scalar == "" || name == "" || strings.Contains(name, ">")) {
					return failed(lockInvalid)
				}
				key, ok := snapshotKey(name, reference.scalar)
				if !ok {
					continue
				}
				if snapshots.child(key) == nil {
					return failed(lockInvalid)
				}
				if separate {
					place := name
					if project != "." {
						place = project + ">" + name
					}
					if len(place) > bom.MaxText {
						return failed(lockInvalid)
					}
					if previous, ok := links[place]; ok && previous != key {
						return failed(lockInvalid)
					}
					if len(links) >= maxLockfileEntries && links[place] == "" {
						return failed(lockTooLarge)
					}
					links[place] = key
					if locations[key] == nil {
						locations[key] = map[string]bool{}
					}
					locations[key][place] = true
				}
				*group.roots = append(*group.roots, key)
				if parsed, ok := parsePnpmKey(key); ok {
					direct[parsed.packageKey] = true
				}
			}
		}
	}
	reachable := func(roots []string) (map[string]bool, bool) {
		seen := map[string]bool{}
		queue := append([]string(nil), roots...)
		for len(queue) > 0 {
			key := queue[len(queue)-1]
			queue = queue[:len(queue)-1]
			if seen[key] {
				continue
			}
			seen[key] = true
			snapshot := snapshots.child(key)
			for _, group := range []string{"dependencies", "optionalDependencies"} {
				deps := snapshot.child(group)
				if deps == nil {
					continue
				}
				if separate && !deps.mapping() {
					return nil, false
				}
				for _, name := range deps.keys {
					if separate && (deps.child(name).scalar == "" || strings.Contains(name, ">")) {
						return nil, false
					}
					next, ok := snapshotKey(name, deps.child(name).scalar)
					if !ok {
						continue
					}
					if snapshots.child(next) == nil {
						return nil, false
					}
					queue = append(queue, next)
				}
			}
		}
		return seen, true
	}
	runtime, ok := reachable(runtimeRoots)
	if !ok {
		return failed(lockInvalid)
	}
	development, ok := reachable(developmentRoots)
	if !ok {
		return failed(lockInvalid)
	}
	if separate {
		return pnpmLocations(packages, snapshots, locations, runtime, development)
	}

	// Only the 0.4.2 projection uses chains and coalesces peer variants.
	scopes := map[string]string{}
	for _, key := range snapshots.keys {
		parsed, ok := parsePnpmKey(key)
		if !ok || packages.child(parsed.packageKey) == nil {
			return failed(lockInvalid)
		}
		scope := "unknown"
		if runtime[key] {
			scope = "runtime"
		} else if development[key] {
			scope = "development"
		}
		if scopes[parsed.packageKey] == "runtime" {
			scope = "runtime"
		}
		scopes[parsed.packageKey] = scope
	}

	// For every package the shortest way from a project to it, as the names of
	// the dependency entries on that way ("express-lite>ms", "packages/shop>ms").
	best := map[string][]string{}
	var queue []string
	offer := func(name, version string, chain []string) {
		key, ok := snapshotKey(name, version)
		if !ok || snapshots.child(key) == nil {
			return
		}
		if current, known := best[key]; known && !shorterChain(chain, current) {
			return
		}
		best[key] = chain
		queue = append(queue, key)
	}
	for _, project := range importers.keys {
		entry := importers.child(project)
		for _, group := range []string{"dependencies", "optionalDependencies", "devDependencies"} {
			deps := entry.child(group)
			if deps == nil {
				continue
			}
			for _, name := range deps.keys {
				chain := []string{name}
				if project != "." {
					chain = []string{project, name}
				}
				offer(name, deps.child(name).child("version").scalar, chain)
			}
		}
	}
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		chain := best[key]
		for _, group := range []string{"dependencies", "optionalDependencies"} {
			deps := snapshots.child(key).child(group)
			if deps == nil {
				continue
			}
			for _, name := range deps.keys {
				offer(name, deps.child(name).scalar, append(append([]string(nil), chain...), name))
			}
		}
	}
	// Variants of one package for different peers are one component.
	chains := map[string][]string{}
	for key, chain := range best {
		parsed, _ := parsePnpmKey(key)
		if current, known := chains[parsed.packageKey]; !known || shorterChain(chain, current) {
			chains[parsed.packageKey] = chain
		}
	}

	result := lockResult{Status: lockRead, DirectKnown: true}
	groups := map[string][]int{}
	var keys []string
	for _, key := range packages.keys {
		parsed, ok := parsePnpmKey(key)
		scope, hasSnapshot := scopes[key]
		if !ok || parsed.packageKey != key || !hasSnapshot {
			return failed(lockInvalid)
		}
		dep := pnpmDependency(parsed, packages.child(key))
		dep.Scope, dep.Direct = scope, direct[key]
		subject := bom.NpmPurl(parsed.name, "")
		groups[subject] = append(groups[subject], len(result.Dependencies))
		keys = append(keys, key)
		result.Dependencies = append(result.Dependencies, dep)
	}
	// Several versions of one package: the one with the shortest way is the main
	// one and has no key; the others are told apart by their way, never by version.
	for _, members := range groups {
		if len(members) < 2 {
			continue
		}
		var known []int
		for _, index := range members {
			if _, ok := chains[keys[index]]; ok {
				known = append(known, index)
			}
		}
		sort.Slice(known, func(i, j int) bool { return shorterChain(chains[keys[known[i]]], chains[keys[known[j]]]) })
		if len(known) == len(members) {
			known = known[1:]
		}
		for _, index := range known {
			result.Dependencies[index].InstanceKey = strings.Join(chains[keys[index]], ">")
		}
	}
	return result
}

func pnpmDependency(parsed pnpmKey, entry *yamlNode) dependency {
	dep := dependency{Name: parsed.name}
	// Registry packages carry their version in the key; others (git, tarball) in "version".
	if parsed.version[0] >= '0' && parsed.version[0] <= '9' {
		dep.Version = parsed.version
		dep.Purl = bom.NpmPurl(parsed.name, parsed.version)
	} else {
		// Not a release of a registry. The address it comes from is not sent.
		dep.Unresolved = true
		dep.Purl = bom.NpmPurl(parsed.name, "")
		if version := entry.child("version"); version != nil {
			dep.Version = version.scalar
		}
	}
	return dep
}

// pnpmLocations keeps importer links separate from graph reachability.
// A snapshot shared by several edges without any importer link is one
// installation. Competing snapshots have no version-independent address.
func pnpmLocations(packages, snapshots *yamlNode, locations map[string]map[string]bool, runtime, development map[string]bool) lockResult {
	result := lockResult{Status: lockRead, DirectKnown: true}
	byPackage := map[string][]string{}
	transitive := map[string]int{}
	root := map[string]bool{}
	for _, key := range snapshots.keys {
		parsed, ok := parsePnpmKey(key)
		if !ok || packages.child(parsed.packageKey) == nil || !snapshots.child(key).mapping() {
			return failed(lockInvalid)
		}
		byPackage[parsed.packageKey] = append(byPackage[parsed.packageKey], key)
		if !runtime[key] && !development[key] {
			continue
		}
		subject := bom.NpmPurl(parsed.name, "")
		if len(locations[key]) == 0 {
			transitive[subject]++
		} else if locations[key][parsed.name] {
			root[subject] = true
		}
	}
	for _, base := range packages.keys {
		parsed, ok := parsePnpmKey(base)
		if !ok || parsed.packageKey != base || !packages.child(base).mapping() {
			return failed(lockInvalid)
		}
		if len(byPackage[base]) == 0 {
			result.Skipped++
		}
		for _, key := range byPackage[base] {
			if !runtime[key] && !development[key] {
				result.Skipped++
				continue
			}
			dep := pnpmDependency(parsed, packages.child(base))
			dep.Scope = "development"
			if runtime[key] {
				dep.Scope = "runtime"
			}
			places := locations[key]
			if len(places) == 0 {
				subject := bom.NpmPurl(parsed.name, "")
				if transitive[subject] != 1 || root[subject] {
					result.Skipped++
					continue
				}
				result.Dependencies = append(result.Dependencies, dep)
				continue
			}
			if len(places) > maxLockfileEntries-len(result.Dependencies) {
				return failed(lockTooLarge)
			}
			ordered := make([]string, 0, len(places))
			for place := range places {
				ordered = append(ordered, place)
			}
			sort.Strings(ordered)
			dep.Direct = true
			for _, place := range ordered {
				dep.InstanceKey = ""
				if place != dep.Name {
					dep.InstanceKey = place
				}
				result.Dependencies = append(result.Dependencies, dep)
			}
		}
	}
	if len(result.Dependencies)+result.Skipped > maxLockfileEntries {
		return failed(lockTooLarge)
	}
	if result.Skipped != 0 {
		result.Status = StatusPartial
	}
	return result
}

// The document with which pnpm 11 and later lock the package manager itself has
// no projects with dependencies of their own.
func isPackageManagerDocument(document *yamlNode) bool {
	importers := document.child("importers")
	if importers == nil || len(importers.keys) == 0 {
		return false
	}
	for _, project := range importers.keys {
		entry := importers.child(project)
		if entry.child("packageManagerDependencies") == nil && entry.child("configDependencies") == nil {
			return false
		}
		for _, group := range []string{"dependencies", "devDependencies", "optionalDependencies"} {
			if entry.child(group) != nil {
				return false
			}
		}
	}
	return true
}
