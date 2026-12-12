package detect

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

// The fixed list of the detection: these paths are read on every host.
var (
	osReleasePaths = []string{"/etc/os-release", "/usr/lib/os-release"}
	dpkgStatusPath = "/var/lib/dpkg/status"
	aptListsDir    = "/var/lib/apt/lists"
)

const (
	maxOSReleaseBytes = 64 << 10
	maxDpkgBytes      = 128 << 20
	maxAptIndexBytes  = 512 << 20
	maxPackages       = 50_000
)

var (
	osIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	osVersionPattern = regexp.MustCompile(`^[0-9][0-9A-Za-z._-]{0,31}$`)
	codenamePattern  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	debNamePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)
	debArchPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	debVersion       = regexp.MustCompile(`^(?:[0-9]+:)?[0-9A-Za-z][0-9A-Za-z.+~-]*$`)
	originPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,63}$`)
)

type osRelease struct {
	ID, VersionID string
	// Codename is VERSION_CODENAME (UBUNTU_CODENAME if that is missing): it tells the pockets
	// of the release from those of another one. It is not part of the output.
	Codename string
}

// AllowSystemPaths puts the fixed list on the guard.
func AllowSystemPaths(guard *fsaccess.Guard, root string) {
	for _, path := range osReleasePaths {
		guard.AllowDetection(filepath.Join(root, path))
	}
	guard.AllowDetection(filepath.Join(root, dpkgStatusPath))
	guard.AllowDir(filepath.Join(root, aptListsDir), isAptIndexName)
}

func isAptIndexName(name string) bool {
	for _, suffix := range []string{"_InRelease", "_Release", "_Packages", "_Packages.gz"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// readOSRelease reads ID, VERSION_ID and the codename. Nothing else of the file is used.
// The status tells a system without the file from one where it cannot be read.
func readOSRelease(files fsaccess.FS, root string) (*osRelease, string) {
	status := StatusAbsent
	for index, path := range osReleasePaths {
		data, err := fsaccess.ReadLimited(files, filepath.Join(root, path), maxOSReleaseBytes)
		if err != nil {
			// /etc/os-release is usually a link to the second path; the link is not followed.
			link := index == 0 && errors.Is(err, syscall.ELOOP)
			if !errors.Is(err, fs.ErrNotExist) && !link {
				status = StatusUnreadable
			}
			continue
		}
		release := &osRelease{}
		ubuntuCodename := ""
		for _, raw := range strings.Split(string(data), "\n") {
			key, value, ok := strings.Cut(strings.TrimSpace(raw), "=")
			if !ok {
				continue
			}
			value = strings.Trim(value, `"'`)
			switch key {
			case "ID":
				release.ID = strings.ToLower(value)
			case "VERSION_ID":
				release.VersionID = value
			case "VERSION_CODENAME":
				release.Codename = strings.ToLower(value)
			case "UBUNTU_CODENAME":
				ubuntuCodename = strings.ToLower(value)
			}
		}
		if release.Codename == "" {
			release.Codename = ubuntuCodename
		}
		if !codenamePattern.MatchString(release.Codename) {
			release.Codename = ""
		}
		if !osIDPattern.MatchString(release.ID) {
			return nil, StatusInvalid
		}
		if !osVersionPattern.MatchString(release.VersionID) {
			release.VersionID = ""
		}
		return release, StatusRead
	}
	return nil, status
}

func osComponent(release *osRelease) bom.Component {
	return bom.Component{Type: "operating-system", BOMRef: "os", Name: release.ID, Version: release.VersionID}
}

type debPackage struct {
	Name, Version, Arch string
	MultiArchSame       bool
	Source, SourceVer   string
	// State is empty for a package that is installed and configured ("ok
	// installed"). Otherwise the state dpkg gives it (unpacked, half-configured,
	// half-installed, triggers-awaited, triggers-pending) or reinst-required for
	// a package dpkg marks as broken.
	State string
}

// The words of the field Status: selection, error flag, state (dpkg(1),
// "Package states"). A line with another word is not taken over.
var (
	dpkgWants  = map[string]bool{"unknown": true, "install": true, "hold": true, "deinstall": true, "purge": true}
	dpkgFlags  = map[string]bool{"ok": true, "reinstreq": true}
	dpkgStates = map[string]bool{
		"not-installed": true, "config-files": true, "half-installed": true, "unpacked": true,
		"half-configured": true, "triggers-awaited": true, "triggers-pending": true, "installed": true,
	}
)

// dpkgState reads the field Status. installed: dpkg lists the package with
// files (everything but not-installed and config-files). state: empty only for
// "ok installed", whatever the selection (a held package is installed as any
// other); otherwise what the platform reports with the package. ok: false for
// a field that is not three known words.
func dpkgState(field string) (installed bool, state string, ok bool) {
	words := strings.Fields(field)
	if len(words) != 3 || !dpkgWants[words[0]] || !dpkgFlags[words[1]] || !dpkgStates[words[2]] {
		return false, "", false
	}
	switch {
	case words[2] == "not-installed" || words[2] == "config-files":
		return false, "", true
	case words[1] == "reinstreq":
		return true, "reinst-required", true
	case words[2] == "installed":
		return true, "", true
	}
	return true, words[2], true
}

type debKey struct{ name, version, arch string }

type countingReader struct {
	inner io.Reader
	read  int64
}

func (c *countingReader) Read(buffer []byte) (int, error) {
	n, err := c.inner.Read(buffer)
	c.read += int64(n)
	return n, err
}

// readDpkgStatus reads the installed packages from the package database.
// skipped counts installed packages that could not be taken over; with any,
// the result is not the whole database and the status says so.
func readDpkgStatus(files fsaccess.FS, root string) (packages []debPackage, status string, skipped int) {
	file, err := files.Open(filepath.Join(root, dpkgStatusPath))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, StatusAbsent, 0
	}
	if err != nil {
		return nil, StatusUnreadable, 0
	}
	defer file.Close()

	current := map[string]string{}
	flush := func() {
		defer func() { current = map[string]string{} }()
		if len(current) == 0 {
			return
		}
		// not-installed and config-files are not installed software. Every other
		// state is: an update that stopped after unpacking leaves the new version
		// in the database, unconfigured, and it is reported with its state.
		installed, state, known := dpkgState(current["Status"])
		if !known {
			skipped++
			return
		}
		if !installed {
			return
		}
		pkg := debPackage{
			Name: current["Package"], Version: current["Version"], Arch: current["Architecture"],
			MultiArchSame: current["Multi-Arch"] == "same", State: state,
		}
		pkg.Source, pkg.SourceVer = pkg.Name, pkg.Version
		if source := current["Source"]; source != "" {
			name, rest, _ := strings.Cut(source, " ")
			pkg.Source = name
			if version := strings.Trim(strings.TrimSpace(rest), "()"); version != "" {
				pkg.SourceVer = version
			}
		}
		if !debNamePattern.MatchString(pkg.Name) || !debVersion.MatchString(pkg.Version) ||
			!debArchPattern.MatchString(pkg.Arch) || !debNamePattern.MatchString(pkg.Source) ||
			!debVersion.MatchString(pkg.SourceVer) || len(packages) >= maxPackages {
			skipped++
			return
		}
		packages = append(packages, pkg)
	}
	wanted := []string{"Package", "Status", "Version", "Architecture", "Multi-Arch", "Source"}
	counted := &countingReader{inner: io.LimitReader(file, maxDpkgBytes+1)}
	err = eachLine(counted, func(line []byte) error {
		if len(bytes.TrimSpace(line)) == 0 {
			flush()
			return nil
		}
		if line[0] == ' ' || line[0] == '\t' {
			return nil
		}
		for _, key := range wanted {
			if value, ok := field(line, key); ok {
				current[key] = value
			}
		}
		return nil
	})
	flush()
	switch {
	case err != nil:
		return nil, StatusUnreadable, 0
	case counted.read > maxDpkgBytes:
		return nil, StatusTooLarge, 0
	case skipped > 0:
		return packages, StatusTruncated, skipped
	}
	return packages, StatusRead, 0
}

// Origins of package sources that belong to the distribution itself; the same
// list as in the package list importer of the platform.
var distroOrigins = map[string][]string{
	"ubuntu": {"Ubuntu", "UbuntuESM", "UbuntuESMApps"},
	"debian": {"Debian"},
}

func isDistroOrigin(osID, origin string) bool {
	for _, known := range distroOrigins[osID] {
		if known == origin {
			return true
		}
	}
	return false
}

// Evidence for the origin "distro".
const (
	// EvidenceExactVersion: a source of the distribution offers exactly the installed version.
	EvidenceExactVersion = "exact_version"
	// EvidencePackageCandidate: only sources of the distribution offer the
	// package, and they offer a newer version than the installed one. That is
	// the usual state of a package with a pending update. The platform may
	// conclude "affected" from it, never an all-clear.
	EvidencePackageCandidate = "package_candidate"
)

type aptOrigin struct {
	distro     bool
	repository string
	evidence   string
}

type debName struct{ name, arch string }

// aptOffer is one version of a package that a source offers.
type aptOffer struct {
	version, origin string
	distro          bool
}

// readAptOrigins looks up where each installed package version comes from: the
// package indexes apt has downloaded name every version a repository offers,
// and the release file next to an index names the origin of the repository.
// The names of the index files contain the address of the mirror; they are
// never part of the output.
func readAptOrigins(files fsaccess.FS, root, osID, codename string, installed []debPackage) (map[debKey]aptOrigin, string) {
	wanted := make(map[debName]bool, len(installed))
	for _, pkg := range installed {
		wanted[debName{pkg.Name, pkg.Arch}] = true
	}
	dir := filepath.Join(root, aptListsDir)
	names, err := files.ReadDir(dir)
	if err != nil {
		return nil, "unavailable"
	}
	releases := map[string]string{} // prefix → Origin
	for _, name := range names {
		for _, suffix := range []string{"_InRelease", "_Release"} {
			prefix, ok := strings.CutSuffix(name, suffix)
			if !ok {
				continue
			}
			if _, known := releases[prefix]; known {
				continue
			}
			releases[prefix] = readReleaseOrigin(files, filepath.Join(dir, name), osID, codename)
		}
	}
	prefixes := make([]string, 0, len(releases))
	for prefix := range releases {
		prefixes = append(prefixes, prefix)
	}
	// Longest first: the most specific release file wins.
	sort.Slice(prefixes, func(i, j int) bool { return len(prefixes[i]) > len(prefixes[j]) })

	offers := map[debName][]aptOffer{}
	read, unreadable := 0, 0
	for _, name := range names {
		if !strings.Contains(name, "_Packages") {
			continue
		}
		if !strings.HasSuffix(name, "_Packages") && !strings.HasSuffix(name, "_Packages.gz") {
			unreadable++ // compressed in a format the standard library does not read
			continue
		}
		origin, found := "", false
		for _, prefix := range prefixes {
			if strings.HasPrefix(name, prefix+"_") {
				origin, found = releases[prefix], true
				break
			}
		}
		if !found || origin == "" {
			unreadable++
			continue
		}
		if !scanPackagesIndex(files, filepath.Join(dir, name), origin, isDistroOrigin(osID, origin), wanted, offers) {
			unreadable++
			continue
		}
		read++
	}
	status := "read"
	switch {
	case read == 0:
		return map[debKey]aptOrigin{}, "unavailable"
	case unreadable > 0:
		status = "partial"
	}

	origins := map[debKey]aptOrigin{}
	for _, pkg := range installed {
		var exactDistro, exactForeign, newest *aptOffer
		foreign := false
		list := offers[debName{pkg.Name, pkg.Arch}]
		for index := range list {
			offer := &list[index]
			if !offer.distro {
				foreign = true
			}
			switch {
			case offer.version == pkg.Version && offer.distro:
				exactDistro = offer
			case offer.version == pkg.Version && exactForeign == nil:
				exactForeign = offer
			}
			if offer.distro && (newest == nil || compareDebVersions(offer.version, newest.version) > 0) {
				newest = offer
			}
		}
		key := debKey{pkg.Name, pkg.Version, pkg.Arch}
		switch {
		case exactDistro != nil:
			// A package the distribution offers counts as the distribution's, even if
			// another repository offers the same version too.
			origins[key] = aptOrigin{distro: true, repository: exactDistro.origin, evidence: EvidenceExactVersion}
		case exactForeign != nil:
			origins[key] = aptOrigin{repository: exactForeign.origin}
		case newest != nil && !foreign && status == "read" && compareDebVersions(pkg.Version, newest.version) < 0:
			// No source offers the installed version any more: an update is pending.
			// Only if every source could be read is it certain that no foreign one
			// offers the package.
			origins[key] = aptOrigin{distro: true, repository: newest.origin, evidence: EvidencePackageCandidate}
		}
	}
	return origins, status
}

// readReleaseOrigin reads the origin of a release file. A source outside the pockets of the
// installed release is named with its suite or codename, so that it counts as foreign.
func readReleaseOrigin(files fsaccess.FS, path, osID, ownCodename string) string {
	file, err := files.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	origin, suite, codename := "", "", ""
	_ = eachLine(io.LimitReader(file, 16<<10), func(line []byte) error {
		if value, ok := field(line, "Origin"); ok && origin == "" {
			origin = value
		}
		if value, ok := field(line, "Suite"); ok && suite == "" {
			suite = value
		}
		if value, ok := field(line, "Codename"); ok && codename == "" {
			codename = value
		}
		return nil
	})
	if !originPattern.MatchString(origin) {
		return ""
	}
	// Backports, proposed updates and a development release carry the origin of the
	// distribution, but its security data do not speak about their versions: such a source
	// counts as foreign, named with its suite.
	for _, name := range []string{suite, codename} {
		if outsideRelease.MatchString(name) {
			return labelledOrigin(origin, name)
		}
	}
	// Another release of the distribution (trixie on bookworm, noble on jammy, Debian's
	// proposed updates): its security data speak about other versions. The
	// pockets of the release keep it: jammy, jammy-security and jammy-updates on jammy.
	if ownCodename != "" && codename != "" && isDistroOrigin(osID, origin) {
		base := strings.ToLower(codename)
		for _, pocket := range []string{"-security", "-updates"} {
			if trimmed, ok := strings.CutSuffix(base, pocket); ok {
				base = trimmed
				break
			}
		}
		if base != ownCodename {
			return labelledOrigin(origin, codename)
		}
	}
	return origin
}

// labelledOrigin names a source of the distribution outside the release, or nothing if the
// name would not be valid.
func labelledOrigin(origin, name string) string {
	labelled := origin + " " + name
	if originPattern.MatchString(labelled) {
		return labelled
	}
	return ""
}

// outsideRelease matches suites and codenames of sources outside the pockets of a release.
var outsideRelease = regexp.MustCompile(`^(?:[a-z0-9.]+-(?:backports|proposed)(?:-sloppy)?|unstable|experimental|sid)$`)

func scanPackagesIndex(files fsaccess.FS, path, origin string, distro bool, wanted map[debName]bool, offers map[debName][]aptOffer) bool {
	file, err := files.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	var reader io.Reader = file
	if strings.HasSuffix(path, ".gz") {
		unzipped, err := gzip.NewReader(file)
		if err != nil {
			return false
		}
		defer unzipped.Close()
		reader = unzipped
	}
	var name debName
	version := ""
	found := map[debName][]aptOffer{}
	flush := func() {
		if wanted[name] && debVersion.MatchString(version) && len(found[name]) < 64 {
			found[name] = append(found[name], aptOffer{version: version, origin: origin, distro: distro})
		}
		name, version = debName{}, ""
	}
	counted := &countingReader{inner: io.LimitReader(reader, maxAptIndexBytes+1)}
	err = eachLine(counted, func(line []byte) error {
		if len(line) == 0 {
			flush()
			return nil
		}
		// Cheap test first: the indexes are large.
		switch line[0] {
		case 'P':
			if value, ok := field(line, "Package"); ok {
				name.name = value
			}
		case 'V':
			if value, ok := field(line, "Version"); ok {
				version = value
			}
		case 'A':
			if value, ok := field(line, "Architecture"); ok {
				name.arch = value
			}
		}
		return nil
	})
	flush()
	// An index that could not be read to its end proves nothing: what it would
	// have offered further down is unknown.
	if err != nil || counted.read > maxAptIndexBytes {
		return false
	}
	for key, list := range found {
		offers[key] = append(offers[key], list...)
	}
	return true
}

// debComponents turns the installed packages into components. The package URL
// is the same whatever the origin, so that the identity does not change when
// the proof arrives later; the property with the origin decides whether the
// platform compares a package with the security data of the distribution.
func debComponents(release *osRelease, packages []debPackage, origins map[debKey]aptOrigin) []bom.Component {
	components := make([]bom.Component, 0, len(packages))
	seen := map[string]bool{}
	for _, pkg := range packages {
		qualifiers := map[string]string{}
		if pkg.MultiArchSame {
			qualifiers["arch"] = pkg.Arch
		}
		// The source package is always stated, also where it has the name of the
		// binary package: the security data of the distributions name the source,
		// and the importer of the platform reads it from this qualifier only.
		qualifiers["upstream"] = pkg.Source
		if pkg.SourceVer != pkg.Version {
			qualifiers["upstream"] = pkg.Source + "@" + pkg.SourceVer
		}
		if release.VersionID != "" {
			qualifiers["distro"] = release.ID + "-" + release.VersionID
		}
		origin, known := origins[debKey{pkg.Name, pkg.Version, pkg.Arch}]
		properties := []bom.Property{}
		switch {
		case known && origin.distro && release.VersionID != "":
			properties = append(properties, bom.Property{Name: PropPackageOrigin, Value: "distro"})
		case known && !origin.distro:
			properties = append(properties, bom.Property{Name: PropPackageOrigin, Value: "upstream"})
		default:
			properties = append(properties, bom.Property{Name: PropPackageOrigin, Value: "unknown"})
		}
		if known {
			properties = append(properties, bom.Property{Name: PropOriginRepository, Value: origin.repository})
		}
		if known && origin.distro && release.VersionID != "" {
			properties = append(properties, bom.Property{Name: PropOriginEvidence, Value: origin.evidence})
		}
		if pkg.State != "" {
			properties = append(properties, bom.Property{Name: PropPackageState, Value: pkg.State})
		}
		purl := bom.Purl("deb", release.ID, pkg.Name, pkg.Version, qualifiers)
		ref := purl
		if seen[ref] || len(purl) > bom.MaxPurl {
			continue
		}
		seen[ref] = true
		components = append(components, bom.Component{
			Type: "library", BOMRef: ref, Name: pkg.Name, Version: pkg.Version, Purl: purl, Properties: properties,
		})
	}
	return components
}

// InstalledPackageNames returns the names of the installed packages, sorted and
// each once, for the summary of the discovery.
func InstalledPackageNames(files fsaccess.FS, root string) ([]string, string) {
	packages, status, _ := readDpkgStatus(files, root)
	seen := map[string]bool{}
	names := make([]string, 0, len(packages))
	for _, pkg := range packages {
		if !seen[pkg.Name] {
			seen[pkg.Name] = true
			names = append(names, pkg.Name)
		}
	}
	sort.Strings(names)
	return names, status
}
