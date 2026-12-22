// Package discover finds the applications of a host by itself:
// lockfiles at the usual places, below the document roots the web servers name
// and in the working directories of systemd units. It reads and executes
// nothing else and sends nothing: what it finds is the input of run and print,
// which still read only what is named.
package discover

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/cms"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

const (
	// MaxDepth: how deep below a place the discovery looks (/var/www/a/b/c).
	MaxDepth = 3
	// Bounds of one run.
	maxListed        = 5000
	maxEntries       = 2000
	maxApplications  = 64
	maxLockfileBytes = 50 << 20
	// maxTotalBytes: what one discovery evaluates at most, over all lockfiles.
	maxTotalBytesDefault = 200 << 20
	maxConfigBytes       = 1 << 20
	maxConfigFiles       = 500
	maxLinkHops          = 40
	// sparseFactor: a lockfile that occupies less than a sixteenth of its size on
	// disk is mostly holes, not text (compression of text stays well above that).
	sparseFactor = 16
	// personUIDFrom: on Debian and Ubuntu the accounts of persons start here;
	// below are system and service accounts.
	personUIDFrom = 1000
)

// maxTotalBytes: the bound over all manifests of one discovery (a variable for tests).
var maxTotalBytes int64 = maxTotalBytesDefault

// Origins of a found application, coarse: where it was found. Sent with it, so
// that who assigns it sees where it comes from.
const (
	OriginWebroot = "webroot"
	OriginUnit    = "unit"
	OriginWWW     = "www"
	OriginSrv     = "srv"
	OriginOpt     = "opt"
	OriginHome    = "home"
)

// Owners of the directory of a found application: the system (root, service
// accounts) or a person.
const (
	OwnerSystem = "system"
	OwnerUser   = "user"
)

type treeRoot struct{ dir, origin string }

// The usual places of applications, below the system root.
var treeRoots = []treeRoot{{"/var/www", OriginWWW}, {"/srv", OriginSrv}, {"/opt", OriginOpt}, {"/home", OriginHome}}

// What the web servers and units name comes first, then the usual places: a
// bound reached by many directories somewhere does not push those out.
var originRank = map[string]int{OriginWebroot: 0, OriginUnit: 1, OriginWWW: 2, OriginSrv: 3, OriginOpt: 4, OriginHome: 5}

// Configuration the discovery reads, only for the directories it names.
var (
	nginxDirs       = []string{"/etc/nginx/sites-enabled", "/etc/nginx/conf.d"}
	nginxAvailable  = "/etc/nginx/sites-available"
	apacheDirs      = []string{"/etc/apache2/sites-enabled"}
	apacheAvailable = "/etc/apache2/sites-available"
	systemdDir      = "/etc/systemd/system"
	dpkgStatus      = "/var/lib/dpkg/status"
	containerSigns  = []string{"/var/run/docker.sock", "/run/docker.sock", "/var/lib/docker", "/run/podman/podman.sock"}
)

// Directories never looked into: dependencies, caches, histories, data.
var skipped = map[string]bool{
	"node_modules": true, "vendor": true, "bower_components": true, "cache": true, "tmp": true,
	"temp": true, "log": true, "logs": true, "storage": true, "releases": true, "shared": true,
	"backup": true, "backups": true, "uploads": true, "lost+found": true, "proc": true,
}

// Names that say nothing about which application it is; the label comes from above.
var generic = map[string]bool{
	"current": true, "release": true, "public": true, "public_html": true, "htdocs": true,
	"httpdocs": true, "html": true, "www": true, "web": true, "app": true, "src": true,
	"site": true, "dist": true, "build": true, "docroot": true, "webroot": true, "code": true,
}

func wireKind(kind string) string {
	if kind == "pipenv" {
		return "pipfile"
	}
	return kind
}

// Lockfile name → kind of the configuration.
var kindOf = func() map[string]string {
	m := map[string]string{}
	for _, p := range readers.LockfilePatterns() {
		if !strings.Contains(p.Pattern, "/") {
			m[strings.ReplaceAll(p.Pattern, "*", "")] = wireKind(p.Kind)
		}
	}
	return m
}()

var (
	nginxRoot      = regexp.MustCompile(`^\s*root\s+["']?(/[^"';\s]+)["']?\s*;`)
	apacheRoot     = regexp.MustCompile(`(?i)^\s*DocumentRoot\s+["']?(/[^"'\s]+)["']?`)
	workingDir     = regexp.MustCompile(`^\s*WorkingDirectory=-?(/\S+)\s*$`)
	labelPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)
	runtimePattern = regexp.MustCompile(`^(php[0-9]+(\.[0-9]+)?(-cli|-fpm)?|nodejs|python3(\.[0-9]+)?|openjdk-[0-9]+-jre(-headless)?|ruby[0-9.]*|golang-[0-9.]+-go|dotnet-runtime-[0-9.]+)$`)
)

// Options come from the configuration and the program, never from what was found.
type Options struct {
	Slot                   identity.SlotKey
	Names                  *identity.Policy
	AppsOff, ContainersOff bool
	// SystemRoot is prepended to every place. Empty on a real host.
	SystemRoot string
	// Exclude: directories (on the host, without the system root) not looked into.
	Exclude []string
	// Include: home directories of persons looked into all the same.
	Include []string
	// Configured: directories of applications the configuration names (as written there).
	Configured []string
	Legacy     bool
	// NoLabels: applications are named by their key only.
	NoLabels bool
	// ContainerList: the configuration names the list of the container timer.
	ContainerList bool
	// Salt makes the key of an application stable on this host and unguessable elsewhere.
	Salt []byte
	// IsPerson tells the account of a person from a system or service account;
	// nil: from uid 1000 on, as Debian and Ubuntu count.
	IsPerson func(uid uint32) bool
	// CMSOff: no CMS is read (discovery_cms_off). CMSContentDirs: the content directories the
	// administrator named (cms_content_dirs), paths on the host.
	CMSOff         bool
	CMSContentDirs []config.ContentDir
}

// FileID names one file whatever path leads to it, with its size when it was found.
type FileID struct {
	Dev, Ino uint64
	Size     int64
}

// Application is one found application.
type Application struct {
	// One-based index of a configured directory also reached by the host
	// walk. The index grants no access and never leaves this process.
	cmsSite    int
	Configured bool
	Marker     string
	Instance   identity.InstanceKey
	// Key is stable as long as the directory stays where it is; the platform assigns by it.
	Key   string
	Label string
	Kind  []string
	// Origin: where it was found (webroot, unit, www, srv, opt, home); Owner:
	// whether the directory belongs to the system or to a person.
	Origin string
	Owner  string
	// Lockfiles: kind → name of the file in Dir. Never sent.
	Lockfiles map[string]string
	// Files: kind → the file that was found there; only that file is evaluated.
	Files map[string]FileID
	// Dir: the real path of the directory on the host, below DirRoot; DirID: the
	// directory that was found there. Evaluation opens it again without following a
	// link and only if it is still that directory.
	DirRoot string
	Dir     string
	DirID   FileID
	// CMS: the installations of WordPress and Shopware in it, with their extensions.
	CMS []cms.Installation
}

// Containers: what became of the containers of the host.
const (
	ContainersAbsent       = "absent"
	ContainersCollected    = "collected"
	ContainersNotCollected = "not_collected"
)

// Result of one discovery.
type Result struct {
	cmsOnly      bool
	Reason       string
	Retry        bool
	SkippedHomes int
	Applications []Application
	Packages     int
	Runtimes     []string
	Containers   string
	// Limited: a bound was reached; not every place was looked at.
	Limited bool
	// SkippedPersons: home directories of persons that hold lockfiles and were not
	// looked into (neither named by a web server or unit nor included).
	SkippedPersons int
	// CopyFailed: lockfiles that Write could not copy (set by Write).
	CopyFailed int
	// CopyErrors: for each of them the kind, the label and the reason, without a
	// path (set by Write; for the journal, not part of the list).
	CopyErrors []string
	// CMSRefused: files of CMS extensions the list of refused names kept closed; the
	// extension is reported with an unknown version (for the journal and the summary).
	CMSRefused int
	// ContentDirs: per entry of cms_content_dirs, in its order, what the discovery made of it
	// (ContentDirUsed or why it had no effect). ContentDirsOf: the fingerprint of those entries,
	// so that the run tells a list of other entries from one of the configuration it reads.
	ContentDirs   []string
	ContentDirsOf string
}

// ContentDirsFingerprint: the first 16 hexadecimal characters of SHA-256 over the entries of
// cms_content_dirs as JSON; empty without entries.
func ContentDirsFingerprint(entries []config.ContentDir) string {
	if len(entries) == 0 {
		return ""
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:16]
}

type finder struct {
	cmsGaps int
	files   *fsaccess.Discovery
	options Options
	listed  int
	limited bool
	// refused: files of CMS extensions the list of refused names kept closed.
	refused int
	// skipped: real paths of home directories of persons with lockfiles that
	// were not looked into.
	skipped []string
}

// candidate: a directory that may hold an application, where it was found and
// the directory its real path must stay within.
type candidate struct {
	dir    string
	root   string
	origin string
	// person: below a directory of a person (/srv/<person>): its name is no label.
	person bool
}

func (f *finder) full(path string) string { return filepath.Join(f.options.SystemRoot, path) }

// host is the path on the host, without the system root.
func (f *finder) host(full string) string {
	if f.options.SystemRoot == "" {
		return full
	}
	relative, err := filepath.Rel(f.options.SystemRoot, full)
	if err != nil || strings.HasPrefix(relative, "..") {
		return full
	}
	return "/" + filepath.ToSlash(relative)
}

func (f *finder) isPerson(uid uint32) bool {
	if f.options.IsPerson != nil {
		return f.options.IsPerson(uid)
	}
	return uid >= personUIDFrom
}

// resolve returns the real path of a path on the host: every link followed, as
// the host would follow it (a link to an absolute path leads below the system
// root). Nothing is opened. False: it does not exist, or the links go round.
func (f *finder) resolve(path string) (string, bool) {
	queue := splitPath(path)
	resolved := "/"
	hops := 0
	for len(queue) > 0 {
		part := queue[0]
		queue = queue[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, part)
		info, err := f.files.Stat(f.full(next))
		if err != nil {
			return "", false
		}
		if info.Mode&fs.ModeSymlink == 0 {
			resolved = next
			continue
		}
		if hops++; hops > maxLinkHops {
			return "", false
		}
		target, err := f.files.Readlink(f.full(next))
		if err != nil || target == "" {
			return "", false
		}
		if filepath.IsAbs(target) {
			resolved = "/"
		}
		queue = append(splitPath(target), queue...)
	}
	return resolved, true
}

func splitPath(path string) []string { return strings.Split(filepath.ToSlash(path), "/") }

// within: path is dir or lies below it.
func within(path, dir string) bool {
	return path == dir || dir == "/" || strings.HasPrefix(path, dir+"/")
}

// upward returns dir and up to n of its parents, as far as they lie at least
// two levels below the root (never /var or /data alone).
func upward(dir string, n int) []string {
	var dirs []string
	for index := 0; index <= n; index++ {
		if len(splitPath(strings.Trim(dir, "/"))) < 2 {
			break
		}
		dirs = append(dirs, dir)
		dir = filepath.Dir(dir)
	}
	return dirs
}

// Allow puts the places of the discovery on its file access.
func Allow(files *fsaccess.Discovery, root string) {
	for _, place := range treeRoots {
		files.AllowTree(filepath.Join(root, place.dir))
	}
	conf := func(name string) bool { return !strings.HasPrefix(name, ".") }
	for _, dir := range append(append([]string{nginxAvailable, apacheAvailable}, nginxDirs...), apacheDirs...) {
		files.AllowConfigDir(filepath.Join(root, dir), conf)
	}
	files.AllowConfigDir(filepath.Join(root, systemdDir), func(name string) bool { return strings.HasSuffix(name, ".service") })
	files.AllowFile(filepath.Join(root, dpkgStatus))
	// The journal of dpkg stands over its status file (the entries are named with digits).
	files.AllowConfigDir(detect.DpkgJournalDir(root), detect.IsDpkgJournalName)
}

// Find looks at the usual places and returns what it found. It does not fail:
// what cannot be read is left out. Every candidate is resolved to its real path
// and taken only if that stays within the directory it was found in; one
// directory counts once, whatever links lead to it.
func Find(files *fsaccess.Discovery, options Options) Result {
	if options.Slot == "" {
		options.Slot = identity.Host
	}
	f := &finder{files: files, options: options}
	byDir := map[string]candidate{}
	add := func(c candidate) {
		c.dir = filepath.Clean(c.dir)
		if old, ok := byDir[c.dir]; ok && originRank[old.origin] <= originRank[c.origin] {
			return
		}
		if len(byDir) < maxListed*2 {
			byDir[c.dir] = c
		}
	}
	for _, dir := range f.webRoots() {
		dirs := upward(dir, 2)
		for _, candidateDir := range dirs {
			add(candidate{dir: candidateDir, root: dirs[len(dirs)-1], origin: OriginWebroot})
		}
	}
	for _, dir := range f.workingDirectories() {
		dirs := upward(dir, 1)
		for _, candidateDir := range dirs {
			add(candidate{dir: candidateDir, root: dirs[len(dirs)-1], origin: OriginUnit})
		}
	}
	if options.Slot != identity.Host {
		// Container images frequently install directly at the application root.
		for _, dir := range []string{"/app", "/usr/src/app", "/home/node/app"} {
			files.AllowTree(f.full(dir))
			f.walk(f.full(dir), 1, candidate{dir: dir, root: dir, origin: OriginUnit}, add)
		}
	}
	for _, place := range treeRoots {
		f.walkRoot(place, add)
	}

	ordered := make([]candidate, 0, len(byDir))
	for _, c := range byDir {
		ordered = append(ordered, c)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if originRank[ordered[i].origin] != originRank[ordered[j].origin] {
			return originRank[ordered[i].origin] < originRank[ordered[j].origin]
		}
		return ordered[i].dir < ordered[j].dir
	})

	// Reserve configured applications, never nominate paths from the
	// configuration. Only an independently reached candidate can supply CMS.
	seen := map[[2]uint64]bool{}
	reserved := map[[2]uint64]int{}
	for i, configured := range options.Configured {
		if real, ok := f.resolve(f.host(filepath.Clean(configured))); ok {
			if info, err := files.Stat(f.full(real)); err == nil {
				id := [2]uint64{info.Dev, info.Ino}
				if reserved[id] != 0 {
					reserved[id] = -1
				} else {
					reserved[id] = i + 1
				}
			}
		}
	}

	// First every candidate with what lies in it: lockfiles and, unless switched off, the
	// roots of WordPress it reaches and what its composer.lock says about a CMS.
	var kept []*foundDir
	for _, c := range ordered {
		if !f.wanted(f.full(c.dir)) {
			continue
		}
		real, ok := f.resolve(c.dir)
		if !ok {
			if f.checkCMS() && f.manual(c.dir) {
				f.cmsGaps++
			}
			continue
		}
		root, ok := f.resolve(c.root)
		if !ok || !within(real, root) || f.excluded(real) || inDependencies(real) {
			continue
		}
		// The directory is opened along its real path without following any
		// link, and what lies in it is looked at relative to that handle: a directory
		// swapped for a link meanwhile fails here instead of leading out of its place.
		dir, err := files.OpenDirNoFollow(f.rootDir(), real)
		if err != nil {
			if f.checkCMS() && (f.manual(c.dir) || f.manual(real)) {
				f.cmsGaps++
			}
			continue
		}
		info, err := dir.Info()
		if err != nil || !info.IsDir {
			if f.checkCMS() && (f.manual(c.dir) || f.manual(real)) {
				f.cmsGaps++
			}
			dir.Close()
			continue
		}
		id := [2]uint64{info.Dev, info.Ino}
		site := reserved[id]
		if seen[id] || site != 0 && !f.checkCMS() {
			dir.Close()
			continue
		}
		if site < 0 || site == 0 && f.manual(c.dir) {
			seen[id] = true
			f.cmsGaps++
			dir.Close()
			continue
		}
		var lockfiles map[string]string
		var ids map[string]FileID
		var size int64
		if !options.AppsOff && site == 0 {
			lockfiles, ids, size = f.lockfilesIn(dir)
		}
		here := &foundDir{c: c, real: real, info: info, lockfiles: lockfiles, ids: ids, size: size}
		if !options.CMSOff {
			if lockfiles["composer"] == "composer.lock" {
				here.lock = readLockSummary(dir)
			}
			here.wordpressRoots = f.wordpressRoots(real, site > 0)
			if len(lockfiles) == 0 && len(here.wordpressRoots) == 0 {
				here.marker = f.cmsMarker(real, site > 0)
			}
		}
		if dir.Close() != nil && site > 0 {
			f.cmsGaps++
			continue
		}
		seen[id] = true
		if len(lockfiles) == 0 && len(here.wordpressRoots) == 0 && here.marker == "" {
			continue
		}
		kept = append(kept, here)
	}
	var contentDirs []string
	if options.CMSOff {
		for range options.CMSContentDirs {
			contentDirs = append(contentDirs, ContentDirCMSOff)
		}
	} else {
		reader := &cmsReader{f: f, budget: maxCMSReadBytes}
		kept, contentDirs = f.cmsInstallations(kept, reader)
		f.refused = reader.refused
	}

	result := Result{CopyFailed: f.cmsGaps, ContentDirs: contentDirs, ContentDirsOf: ContentDirsFingerprint(options.CMSContentDirs)}
	labels := map[string]int{}
	var total int64
	for _, here := range kept {
		c, real, info := here.c, here.real, here.info
		if len(here.lockfiles) == 0 && len(here.installations) == 0 && here.marker == "" {
			continue
		}
		if len(result.Applications) == maxApplications {
			f.limited = true
			break
		}
		if total+here.size > maxTotalBytes {
			f.limited = true
			continue
		}
		total += here.size
		kinds := make([]string, 0, len(here.lockfiles))
		for kind := range here.lockfiles {
			kinds = append(kinds, kind)
		}
		sort.Strings(kinds)
		key := legacyApplicationKey(options.Salt, c.dir)
		label := "app-" + key[:6]
		origin := identity.SystemDirectory
		if c.person || f.isPerson(info.UID) || f.personalAncestor(c.dir) || f.personalAncestor(real) {
			origin = identity.PersonDirectory
		}
		candidate := c.dir
		for candidate != "/" && generic[strings.ToLower(filepath.Base(candidate))] {
			candidate = filepath.Dir(candidate)
		}
		if candidate != "/" && candidate != "/srv" && candidate != "/opt" && candidate != "/var" {
			name, err := options.Names.Local(identity.Application, options.Slot, filepath.Join(filepath.Dir(candidate), strings.ToLower(filepath.Base(candidate))), origin, c.dir, real)
			if err == nil && name.Label != "" && !strings.HasPrefix(name.Label, "app-") {
				label = name.Label
			}
		}
		instance, err := options.Names.Instance("application", options.Slot, real)
		if err != nil {
			result.CopyFailed++
			continue
		}
		if options.Slot != identity.Host {
			key = string(instance)[:16]
			label = "app-" + key[:6]
		}
		base := label
		for labels[label] != 0 {
			labels[base]++
			label = base[:min(34, len(base))] + "-" + strconv.Itoa(labels[base])
		}
		labels[label] = 1
		owner := OwnerSystem
		if origin == identity.PersonDirectory {
			owner = OwnerUser
		}
		result.Applications = append(result.Applications, Application{
			cmsSite: reserved[[2]uint64{info.Dev, info.Ino}],
			Key:     key, Instance: instance, Label: label, Kind: kinds, Origin: c.origin, Owner: owner,
			Lockfiles: here.lockfiles, Files: here.ids,
			DirRoot: f.rootDir(), Dir: real, DirID: FileID{Dev: info.Dev, Ino: info.Ino},
			CMS: here.installations, Marker: here.marker,
		})
	}
	result.CMSRefused = f.refused

	names, status := detect.InstalledPackageNames(files, options.SystemRoot)
	if status == detect.StatusRead || status == detect.StatusTruncated {
		result.Packages = len(names)
		for _, name := range names {
			if runtimePattern.MatchString(name) && len(result.Runtimes) < 12 {
				result.Runtimes = append(result.Runtimes, name)
			}
		}
	}
	result.Containers = ContainersAbsent
	if options.ContainersOff {
		result.Containers = ContainersNotCollected
	}
	for _, sign := range containerSigns {
		if options.ContainersOff {
			break
		}
		// The host's /run is deliberately hidden in this mount namespace.
		if options.SystemRoot == "" && sign != "/var/lib/docker" {
			continue
		}
		if _, err := files.Stat(f.full(sign)); err == nil {
			result.Containers = ContainersNotCollected
			if options.ContainerList {
				result.Containers = ContainersCollected
			}
			break
		}
	}
	result.Limited = f.limited
	// A skipped home counts only if nothing in it was found another way (a unit).
	for _, home := range f.skipped {
		reached := false
		for _, app := range result.Applications {
			reached = reached || within(app.Dir, home)
		}
		if !reached {
			result.SkippedPersons++
		}
	}
	return result
}

// included: the administrator named the directory to be looked into all the same.
func (f *finder) included(host string) bool {
	for _, dir := range f.options.Include {
		if filepath.Clean(dir) == host {
			return true
		}
	}
	return false
}

// holdsLockfiles: a lockfile lies in dir or below it, to MaxDepth; only names
// are looked at, nothing is opened or kept.
func (f *finder) holdsLockfiles(dir string, depth int) bool {
	for name := range kindOf {
		if info, err := f.files.Stat(filepath.Join(dir, name)); err == nil && info.Mode.IsRegular() {
			return true
		}
	}
	if depth == MaxDepth || f.listed >= maxListed {
		return false
	}
	f.listed++
	names, err := f.files.ReadDir(dir)
	if err != nil {
		return false
	}
	if len(names) > maxEntries {
		names = names[:maxEntries]
	}
	for _, name := range names {
		if strings.HasPrefix(name, ".") || skipped[strings.ToLower(name)] {
			continue
		}
		path := filepath.Join(dir, name)
		if info, err := f.files.Stat(path); err == nil && info.IsDir && f.holdsLockfiles(path, depth+1) {
			return true
		}
	}
	return false
}

// walkRoot lists one of the usual places. Below /home only the directories of
// system and service accounts are looked into: a directory of a person counts
// only where a web server or a unit names it. Below /var/www, /srv and /opt the
// name of a directory of a person is never a label.
func (f *finder) walkRoot(place treeRoot, add func(candidate)) {
	full := f.full(place.dir)
	if f.listed >= maxListed {
		f.limited = true
		return
	}
	f.listed++
	names, err := f.files.ReadDir(full)
	if err != nil {
		return
	}
	if len(names) > maxEntries {
		names, f.limited = names[:maxEntries], true
	}
	for _, name := range names {
		if strings.HasPrefix(name, ".") || skipped[strings.ToLower(name)] {
			continue
		}
		dir := filepath.Join(place.dir, name)
		if !f.wanted(f.full(dir)) {
			continue
		}
		// Whose directory it is: a person's directory below /home is not looked into;
		// elsewhere its name is never a label.
		real, ok := f.resolve(dir)
		if !ok {
			if f.checkCMS() && f.manual(dir) {
				f.cmsGaps++
			}
			continue
		}
		info, err := f.files.Stat(f.full(real))
		if err != nil || !info.IsDir {
			continue
		}
		person := f.isPerson(info.UID)
		if person && place.origin == OriginHome && !f.included(dir) {
			// Not looked into; counted if it holds lockfiles, so that it does not go
			// unnoticed. Nothing of it is copied.
			if !f.options.AppsOff && f.holdsLockfiles(f.full(real), 1) {
				f.skipped = append(f.skipped, real)
			}
			continue
		}
		top := candidate{dir: dir, root: place.dir, origin: place.origin, person: person}
		f.walk(f.full(dir), 1, top, add)
	}
}

// walk lists directories below a place, to MaxDepth. A link is looked at as a
// candidate (deployments link "current" to a release) but not walked into.
// Below the first level a candidate must stay within its directory of the first level.
func (f *finder) walk(dir string, depth int, top candidate, add func(candidate)) {
	here := top
	here.dir = f.host(dir)
	if depth > 1 {
		here.root = top.dir
	}
	add(here)
	// An explicitly named directory can now be checked at this level.
	// Do not use it as an entry point for new application searches below it.
	if depth == MaxDepth || f.manual(here.dir) {
		return
	}
	info, err := f.files.Stat(dir)
	if err != nil || !info.IsDir {
		return
	}
	if f.listed >= maxListed {
		f.limited = true
		return
	}
	f.listed++
	names, err := f.files.ReadDir(dir)
	if err != nil {
		return
	}
	if len(names) > maxEntries {
		names, f.limited = names[:maxEntries], true
	}
	for _, name := range names {
		if strings.HasPrefix(name, ".") || skipped[strings.ToLower(name)] {
			continue
		}
		path := filepath.Join(dir, name)
		if !f.wanted(path) {
			continue
		}
		info, err := f.files.Stat(path)
		switch {
		case err != nil:
			if f.checkCMS() && f.manual(f.host(path)) {
				f.cmsGaps++
			}
		case info.IsDir:
			f.walk(path, depth+1, top, add)
		case info.Mode&fs.ModeSymlink != 0:
			link := top
			link.dir, link.root = f.host(path), top.dir
			add(link)
		}
	}
}

func (f *finder) checkCMS() bool {
	return f.options.Slot == identity.Host && !f.options.CMSOff && !f.options.Legacy
}

func (f *finder) manual(host string) bool {
	for _, configured := range f.options.Configured {
		if f.host(filepath.Clean(configured)) == host {
			return true
		}
	}
	return false
}

// Only the regular CMS walk may reconsider an already configured location.
func (f *finder) wanted(full string) bool {
	host := f.host(full)
	for _, part := range strings.Split(host, "/") {
		if skipped[strings.ToLower(part)] || (strings.HasPrefix(part, ".") && part != "") {
			return false
		}
	}
	if f.excluded(host) {
		return false
	}
	return f.checkCMS() || !f.manual(host)
}

// excluded: the administrator excluded the path on the host or a directory above it.
func (f *finder) excluded(host string) bool {
	for _, excluded := range f.options.Exclude {
		excluded = filepath.Clean(excluded)
		if host == excluded || strings.HasPrefix(host, excluded+"/") {
			return true
		}
	}
	return false
}

// inDependencies: a real path inside the dependencies of another project (a link
// may lead there, a deployment's "releases" may not).
func inDependencies(real string) bool {
	for _, part := range splitPath(real) {
		switch strings.ToLower(part) {
		case "node_modules", "vendor", "bower_components":
			return true
		}
	}
	return false
}

// rootDir: the system root the directories are opened below.
func (f *finder) rootDir() string {
	if f.options.SystemRoot == "" {
		return "/"
	}
	return f.options.SystemRoot
}

// lockfilesIn returns the lockfiles in an open directory by kind (their names):
// regular files with one name, within the size bound and not mostly holes, with
// what identifies each and their size together. With npm and pnpm both, pnpm is
// the one the project uses.
func (f *finder) lockfilesIn(dir fsaccess.Dir) (map[string]string, map[string]FileID, int64) {
	found := map[string]string{}
	ids := map[string]FileID{}
	for name := range kindOf {
		info, err := dir.StatAt(name)
		if err != nil || !info.Mode.IsRegular() || info.Size > maxLockfileBytes || info.Nlink > 1 {
			continue
		}
		if info.Size > 1<<20 && info.Blocks*512*sparseFactor < info.Size {
			continue
		}
		kind := kindOf[name]
		if old := found[kind]; old != "" && old < name {
			continue
		}
		found[kind] = name
		ids[kind] = FileID{Dev: info.Dev, Ino: info.Ino, Size: info.Size}
	}
	// Installed manifests and named requirements are only evidence of a
	// place for the registered readers. Never list vendor or node_modules.
	for _, pattern := range readers.LockfilePatterns() {
		if found[pattern.Kind] != "" || !strings.ContainsAny(pattern.Pattern, "*/") {
			continue
		}
		name, id, ok := f.manifest(dir.Path(), strings.Split(pattern.Pattern, "/"))
		if ok {
			found[pattern.Kind], ids[pattern.Kind] = name, id
		}
	}
	if _, pnpm := found["pnpm"]; pnpm {
		delete(found, "npm")
		delete(ids, "npm")
	}
	var size int64
	for _, id := range ids {
		size += id.Size
	}
	return found, ids, size
}

// Only patterns from the fixed reader table reach this walk. Every path
// segment is checked separately, including the fixed parents of METADATA.
func (f *finder) manifest(dir string, parts []string) (string, FileID, bool) {
	var zero FileID
	names := []string{parts[0]}
	if strings.Contains(parts[0], "*") {
		if len(parts) == 1 && !f.wanted(dir) {
			return "", zero, false
		}
		if f.listed >= maxListed {
			f.limited = true
			return "", zero, false
		}
		f.listed++
		listed, err := f.files.ReadDir(dir)
		if err != nil {
			return "", zero, false
		}
		if len(listed) > maxEntries {
			f.limited = true
			listed = listed[:maxEntries]
		}
		names = listed
	}
	for _, n := range names {
		if matched, _ := filepath.Match(parts[0], n); !matched || n == "." || n == ".." || filepath.Base(n) != n {
			continue
		}
		p := filepath.Join(dir, n)
		st, err := f.files.Stat(p)
		if err != nil || st.Mode&fs.ModeSymlink != 0 {
			continue
		}
		if len(parts) == 1 {
			if st.Mode.IsRegular() && st.Nlink == 1 && st.Size <= maxLockfileBytes && (st.Size <= 1<<20 || st.Blocks*512*sparseFactor >= st.Size) {
				return n, FileID{Dev: st.Dev, Ino: st.Ino, Size: st.Size}, true
			}
		} else if st.IsDir {
			if rest, id, ok := f.manifest(p, parts[1:]); ok {
				return n + "/" + rest, id, true
			}
		}
	}
	return "", zero, false
}

// legacyApplicationKey: the first 16 hexadecimal characters of SHA-256 over salt and directory.
func legacyApplicationKey(salt []byte, dir string) string {
	hash := sha256.New()
	hash.Write(salt)
	hash.Write([]byte{0})
	hash.Write([]byte(dir))
	return hex.EncodeToString(hash.Sum(nil))[:16]
}

// Check aliases too, including a web root named directly by a unit.
func (f *finder) personalAncestor(p string) bool {
	for ; p != "/" && p != "."; p = filepath.Dir(p) {
		st, err := f.files.Stat(f.full(p))
		if err != nil || st.Mode&fs.ModeSymlink == 0 && f.isPerson(st.UID) {
			return true
		}
	}
	return false
}

// webRoots reads the document roots the web servers name. Only the value of
// the one directive is taken; the rest of a file is skipped.
func (f *finder) webRoots() []string {
	var roots []string
	read := func(dirs []string, available string, pattern *regexp.Regexp) {
		for _, dir := range dirs {
			names, err := f.files.ReadDir(f.full(dir))
			if err != nil {
				continue
			}
			for index, name := range names {
				if index == maxConfigFiles || strings.HasPrefix(name, ".") {
					continue
				}
				path := f.full(filepath.Join(dir, name))
				info, err := f.files.Stat(path)
				if err != nil {
					continue
				}
				// sites-enabled links to sites-available.
				if info.Mode&fs.ModeSymlink != 0 && available != "" {
					path = f.full(filepath.Join(available, name))
				}
				roots = append(roots, f.directive(path, pattern)...)
			}
		}
	}
	read(nginxDirs, nginxAvailable, nginxRoot)
	read(apacheDirs, apacheAvailable, apacheRoot)
	return roots
}

// workingDirectories reads WorkingDirectory= of the units an administrator put
// into /etc/systemd/system.
func (f *finder) workingDirectories() []string {
	names, err := f.files.ReadDir(f.full(systemdDir))
	if err != nil {
		return nil
	}
	var dirs []string
	for index, name := range names {
		if index == maxConfigFiles || !strings.HasSuffix(name, ".service") {
			continue
		}
		dirs = append(dirs, f.directive(f.full(filepath.Join(systemdDir, name)), workingDir)...)
	}
	return dirs
}

// directive returns the paths one directive names in a file, cleaned; nothing
// else of the file leaves this function.
func (f *finder) directive(path string, pattern *regexp.Regexp) []string {
	file, err := f.files.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var found []string
	scanner := bufio.NewScanner(io.LimitReader(file, maxConfigBytes))
	scanner.Buffer(make([]byte, 64<<10), 64<<10)
	for scanner.Scan() {
		match := pattern.FindStringSubmatch(scanner.Text())
		if len(match) == 2 && !strings.ContainsAny(match[1], "$*?[") {
			found = append(found, filepath.Clean(match[1]))
		}
	}
	return found
}

// Configured returns the directories of the applications the configuration names.
func Configured(cfg *config.Config) []string {
	var dirs []string
	for _, app := range cfg.Applications {
		dirs = append(dirs, app.Path)
	}
	return dirs
}

// searchView is a sequential adapter for the pre-existing finder. Root
// validates each access, including every name after link resolution. The
// discovery allowlists outside this adapter still restrict the file names.
type searchView struct {
	root              *fsaccess.Root
	resolved, opening string
	truncated         bool
	budget            *readers.Budget
	failure           error
}

func newSearchView(b *readers.Budget) (*searchView, error) {
	v := &searchView{budget: b}
	root, err := fsaccess.NewHost(fsaccess.Policy{Allow: func(p string) bool { v.resolved = p; return v.opening == "" || p == v.opening }})
	if err != nil {
		return nil, err
	}
	v.root = root
	return v, nil
}
func (v *searchView) charge() error {
	if v.failure != nil {
		return v.failure
	}
	if !v.budget.Active() {
		v.failure = errBudget
		return errBudget
	}
	return nil
}
func (v *searchView) record(err error) error {
	if errors.Is(err, fsaccess.ErrMountChanged) || errors.Is(err, fsaccess.ErrMountSkipped) || errors.Is(err, fsaccess.ErrChanged) || errors.Is(err, fsaccess.ErrDescriptors) || errors.Is(err, fsaccess.ErrUnreadable) || errors.Is(err, fs.ErrPermission) {
		v.failure = err
	}
	return err
}
func (v *searchView) Stat(p string) (fsaccess.Info, error) {
	if err := v.charge(); err != nil {
		return fsaccess.Info{}, err
	}
	st, err := v.root.DiscoveryMetadata(p)
	if err == nil && v.resolved != p {
		return fsaccess.Info{Mode: fs.ModeSymlink}, nil
	}
	return st, v.record(err)
}
func (v *searchView) Readlink(p string) (string, error) {
	st, err := v.Stat(p)
	if err != nil || st.Mode&fs.ModeSymlink == 0 {
		return "", fsaccess.ErrDenied
	}
	return v.resolved, nil
}
func (v *searchView) ReadDir(p string) ([]string, error) {
	if err := v.charge(); err != nil {
		return nil, err
	}
	v.opening = p
	names, err := v.root.ReadDir(p)
	v.opening = ""
	var cut *fsaccess.Truncated
	if errors.As(err, &cut) {
		v.truncated = true
		err = nil
	}
	if v.resolved != p && err == nil {
		return nil, fsaccess.ErrDenied
	}
	return names, v.record(err)
}

type metered struct {
	fsaccess.File
	v *searchView
}

func (m metered) Read(p []byte) (int, error) {
	if err := m.v.charge(); err != nil {
		return 0, err
	}
	size := m.v.budget.DiscoveryClaim(len(p))
	if size == 0 && len(p) > 0 {
		m.v.failure = errBudget
		return 0, errBudget
	}
	n, err := m.File.Read(p[:size])
	m.v.budget.DiscoveryRefund(size - n)
	return n, m.v.record(err)
}
func (m metered) Close() error {
	err := m.File.Close()
	if err != nil {
		m.v.failure = err
	}
	return err
}
func (v *searchView) Open(p string) (io.ReadCloser, error) {
	if err := v.charge(); err != nil {
		return nil, err
	}
	if !v.budget.DiscoveryOpen() {
		v.failure = errBudget
		return nil, errBudget
	}
	v.opening = p
	file, err := v.root.Open(p)
	v.opening = ""
	if err != nil {
		return nil, v.record(err)
	}
	if v.resolved != p {
		file.Close()
		return nil, fsaccess.ErrDenied
	}
	return metered{file.(fsaccess.File), v}, nil
}

type searchDir struct {
	v  *searchView
	p  string
	id fsaccess.Info
}

func (v *searchView) OpenDirNoFollow(root, rel string) (fsaccess.Dir, error) {
	if root != "/" {
		return nil, fsaccess.ErrDenied
	}
	p := filepath.Join(root, rel)
	st, err := v.Stat(p)
	if err != nil {
		return nil, err
	}
	if !st.IsDir {
		return nil, fsaccess.ErrDenied
	}
	return searchDir{v, p, st}, nil
}
func (d searchDir) Path() string { return d.p }
func (d searchDir) Info() (fsaccess.Info, error) {
	st, err := d.v.Stat(d.p)
	if err != nil {
		return st, err
	}
	if st.Ino != d.id.Ino || st.Dev != d.id.Dev || !st.IsDir {
		return st, d.v.record(fsaccess.ErrChanged)
	}
	return st, nil
}
func (d searchDir) Close() error { _, err := d.Info(); return err }
func (d searchDir) StatAt(n string) (fsaccess.Info, error) {
	if filepath.Base(n) != n || n == ".." || n == "." {
		return fsaccess.Info{}, fsaccess.ErrDenied
	}
	if _, err := d.Info(); err != nil {
		return fsaccess.Info{}, err
	}
	return d.v.Stat(filepath.Join(d.p, n))
}
func (d searchDir) OpenAt(n string) (io.ReadCloser, fsaccess.Info, error) {
	st, err := d.StatAt(n)
	if err != nil {
		return nil, st, err
	}
	if !st.Mode.IsRegular() {
		return nil, st, fsaccess.ErrNotRegular
	}
	file, err := d.v.Open(filepath.Join(d.p, n))
	if err != nil {
		return nil, st, err
	}
	got := file.(metered).Info()
	if got.Dev != st.Dev || got.Ino != st.Ino || d.Close() != nil {
		file.Close()
		return nil, st, d.v.record(fsaccess.ErrChanged)
	}
	return file, got, nil
}
func (d searchDir) Names(maximum int) ([]string, int, error) {
	if _, err := d.Info(); err != nil {
		return nil, 0, err
	}
	names, err := d.v.ReadDir(d.p)
	return names[:min(maximum, len(names))], max(0, len(names)-maximum), err
}
