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
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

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
	// maxTotalBytes: what one discovery copies at most, over all lockfiles. The
	// directory keeps the copies of this discovery and of the one before.
	maxTotalBytesDefault = 200 << 20
	maxConfigBytes       = 1 << 20
	maxConfigFiles       = 500
	maxLinkHops          = 16
	// sparseFactor: a lockfile that occupies less than a sixteenth of its size on
	// disk is mostly holes, not text (compression of text stays well above that).
	sparseFactor = 16
	// personUIDFrom: on Debian and Ubuntu the accounts of persons start here;
	// below are system and service accounts.
	personUIDFrom = 1000
)

// maxTotalBytes: the bound over all copies of one discovery (a variable for tests).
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

// Lockfile name → kind of the configuration.
var kindOf = map[string]string{
	"composer.lock":     "composer",
	"package-lock.json": "npm",
	"pnpm-lock.yaml":    "pnpm",
}

var (
	nginxRoot      = regexp.MustCompile(`^\s*root\s+["']?(/[^"';\s]+)["']?\s*;`)
	apacheRoot     = regexp.MustCompile(`(?i)^\s*DocumentRoot\s+["']?(/[^"'\s]+)["']?`)
	workingDir     = regexp.MustCompile(`^\s*WorkingDirectory=-?(/\S+)\s*$`)
	labelPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)
	runtimePattern = regexp.MustCompile(`^(php[0-9]+(\.[0-9]+)?(-cli|-fpm)?|nodejs|python3(\.[0-9]+)?|openjdk-[0-9]+-jre(-headless)?|ruby[0-9.]*|golang-[0-9.]+-go|dotnet-runtime-[0-9.]+)$`)
)

// Options come from the configuration and the program, never from what was found.
type Options struct {
	// SystemRoot is prepended to every place. Empty on a real host.
	SystemRoot string
	// Exclude: directories (on the host, without the system root) not looked into.
	Exclude []string
	// Include: home directories of persons looked into all the same.
	Include []string
	// Configured: directories of applications the configuration names (as written there).
	Configured []string
	// NoLabels: applications are named by their key only.
	NoLabels bool
	// ContainerList: the configuration names the list of the container timer.
	ContainerList bool
	// Salt makes the key of an application stable on this host and unguessable elsewhere.
	Salt []byte
	// IsPerson tells the account of a person from a system or service account;
	// nil: from uid 1000 on, as Debian and Ubuntu count.
	IsPerson func(uid uint32) bool
}

// FileID names one file whatever path leads to it, with its size when it was found.
type FileID struct {
	Dev, Ino uint64
	Size     int64
}

// Application is one found application.
type Application struct {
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
	// Files: kind → the file that was found there; a copy is made only of that file.
	Files map[string]FileID
	// Dir: the real path of the directory on the host, below DirRoot; DirID: the
	// directory that was found there. The copy opens it again without following a
	// link and only if it is still that directory.
	DirRoot string
	Dir     string
	DirID   FileID
}

// Containers: what became of the containers of the host.
const (
	ContainersAbsent       = "absent"
	ContainersCollected    = "collected"
	ContainersNotCollected = "not_collected"
)

// Result of one discovery.
type Result struct {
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
}

type finder struct {
	files   *fsaccess.Discovery
	options Options
	listed  int
	limited bool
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
}

// Find looks at the usual places and returns what it found. It does not fail:
// what cannot be read is left out. Every candidate is resolved to its real path
// and taken only if that stays within the directory it was found in; one
// directory counts once, whatever links lead to it.
func Find(files *fsaccess.Discovery, options Options) Result {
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

	// A directory the configuration names already is not found a second time,
	// whatever path the configuration gives for it.
	seen := map[[2]uint64]bool{}
	for _, configured := range options.Configured {
		if real, ok := f.resolve(f.host(filepath.Clean(configured))); ok {
			if info, err := files.Stat(f.full(real)); err == nil {
				seen[[2]uint64{info.Dev, info.Ino}] = true
			}
		}
	}

	result := Result{}
	labels := map[string]int{}
	var total int64
	for _, c := range ordered {
		if !f.wanted(f.full(c.dir)) {
			continue
		}
		real, ok := f.resolve(c.dir)
		if !ok {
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
			continue
		}
		info, err := dir.Info()
		if err != nil || !info.IsDir {
			dir.Close()
			continue
		}
		id := [2]uint64{info.Dev, info.Ino}
		if seen[id] {
			dir.Close()
			continue
		}
		lockfiles, ids, size := lockfilesIn(dir)
		dir.Close()
		if len(lockfiles) == 0 {
			continue
		}
		seen[id] = true
		if len(result.Applications) == maxApplications {
			f.limited = true
			break
		}
		if total+size > maxTotalBytes {
			f.limited = true
			continue
		}
		total += size
		kinds := make([]string, 0, len(lockfiles))
		for kind := range lockfiles {
			kinds = append(kinds, kind)
		}
		sort.Strings(kinds)
		key := keyOf(options.Salt, c.dir)
		label := "app-" + key[:6]
		if !options.NoLabels {
			label = labelOf(c.dir, kinds[0], c.person)
		}
		labels[label]++
		if labels[label] > 1 {
			label += "-" + strconv.Itoa(labels[label])
		}
		owner := OwnerSystem
		if f.isPerson(info.UID) {
			owner = OwnerUser
		}
		result.Applications = append(result.Applications, Application{
			Key: key, Label: label, Kind: kinds, Origin: c.origin, Owner: owner,
			Lockfiles: lockfiles, Files: ids,
			DirRoot: f.rootDir(), Dir: real, DirID: FileID{Dev: info.Dev, Ino: info.Ino},
		})
	}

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
	for _, sign := range containerSigns {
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
	for _, name := range fsaccess.LockfileNames {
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
			if f.holdsLockfiles(f.full(real), 1) {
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
	if depth == MaxDepth {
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
		case info.IsDir:
			f.walk(path, depth+1, top, add)
		case info.Mode&fs.ModeSymlink != 0:
			link := top
			link.dir, link.root = f.host(path), top.dir
			add(link)
		}
	}
}

// wanted: not excluded, not configured already, not inside dependencies.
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
	for _, configured := range f.options.Configured {
		if filepath.Clean(configured) == full || filepath.Clean(configured) == host {
			return false
		}
	}
	return true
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
func lockfilesIn(dir fsaccess.Dir) (map[string]string, map[string]FileID, int64) {
	found := map[string]string{}
	ids := map[string]FileID{}
	for _, name := range fsaccess.LockfileNames {
		info, err := dir.StatAt(name)
		if err != nil || !info.Mode.IsRegular() || info.Size > maxLockfileBytes || info.Nlink > 1 {
			continue
		}
		if info.Size > 1<<20 && info.Blocks*512*sparseFactor < info.Size {
			continue
		}
		kind := kindOf[name]
		found[kind] = name
		ids[kind] = FileID{Dev: info.Dev, Ino: info.Ino, Size: info.Size}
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

// keyOf: the first 16 hexadecimal characters of SHA-256 over salt and directory.
func keyOf(salt []byte, dir string) string {
	hash := sha256.New()
	hash.Write(salt)
	hash.Write([]byte{0})
	hash.Write([]byte(dir))
	return hex.EncodeToString(hash.Sum(nil))[:16]
}

// labelOf names an application by its directory: the last name that says
// something (not "current", "public" and the like), never the place itself and
// never the user name below /home or the name of a directory of a person below
// /srv, and never a name with a dot (a host name). Otherwise by kind.
func labelOf(dir, kind string, person bool) string {
	parts := strings.Split(strings.Trim(dir, "/"), "/")
	floor := 0
	switch {
	case len(parts) >= 2 && parts[0] == "var" && parts[1] == "www":
		floor = 2
	case len(parts) >= 2 && parts[0] == "home":
		floor = 2
	case len(parts) >= 1 && (parts[0] == "srv" || parts[0] == "opt"):
		floor = 1
	}
	// The directory of the first level belongs to a person: its name is a user name.
	if person && parts[0] != "home" {
		floor++
	}
	for index := len(parts) - 1; index >= floor; index-- {
		name := strings.ToLower(parts[index])
		if generic[name] {
			continue
		}
		if labelPattern.MatchString(name) {
			return name
		}
		break
	}
	return kind + "-app"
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
