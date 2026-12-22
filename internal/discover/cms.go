package discover

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/cms"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

// The discovery reads the extensions of WordPress and Shopware in the applications it finds:
// the version file of the core of WordPress, the headers of plugins and themes, composer.json
// of Shopware plugins and manifest.xml of Shopware apps. It opens these files only, through a
// handle of their directory that refuses every other name (fsaccess.Discovery.OpenCMSDir), and
// lets out of a file only whether it has a header, the version in the form of a version and the
// class of Update URI. wp-config.php is never opened.

// maxCMSReadBytes: what one discovery reads of the files of CMS at most, besides the lockfiles.
// maxDirNames: names listed in one directory of extensions; beyond them names are counted. Both
// are variables for tests.
var (
	maxCMSReadBytes int64 = 64 << 20
	maxDirNames           = 20_000
)

// errBudget: the budget of the discovery for reading the files of CMS is spent.
var errBudget = errors.New("the budget for reading is spent")

var wpVersion = regexp.MustCompile(`\$wp_version\s*=\s*'([^'\n]*)'\s*;`)

// lockSummary: what a composer.lock says about a CMS in its application.
type lockSummary struct {
	// WordPressCore: a package of type wordpress-core (Bedrock, johnpbloch).
	WordPressCore bool
	// ShopwareCore: shopware/core, else shopware/platform, else empty.
	ShopwareCore string
}

// readLockSummary reads composer.lock in an open directory for the names and types of its
// packages; nothing else of it is kept.
func readLockSummary(dir fsaccess.Dir) lockSummary {
	file, _, err := dir.OpenAt("composer.lock")
	if err != nil {
		return lockSummary{}
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxLockfileBytes+1))
	if err != nil || len(data) > maxLockfileBytes {
		return lockSummary{}
	}
	var lock struct {
		Packages []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"packages"`
	}
	if json.Unmarshal(data, &lock) != nil {
		return lockSummary{}
	}
	var summary lockSummary
	for _, pkg := range lock.Packages {
		switch {
		case pkg.Type == "wordpress-core":
			summary.WordPressCore = true
		case strings.EqualFold(pkg.Name, "shopware/core"):
			summary.ShopwareCore = "shopware/core"
		case strings.EqualFold(pkg.Name, "shopware/platform") && summary.ShopwareCore == "":
			summary.ShopwareCore = "shopware/platform"
		}
	}
	return summary
}

// cmsReader reads the files of CMS within one budget for one discovery.
type cmsReader struct {
	f      *finder
	budget int64
	// refused: files of extensions the list of refused names kept closed (for the journal).
	refused int
}

// read reads one file of an open CMS directory: the first limit bytes (whole: the file must
// not be larger), within the budget.
func (r *cmsReader) read(dir fsaccess.Dir, name string, limit int, whole bool) ([]byte, error) {
	if !fsaccess.IsCMSFileName(name) {
		r.refused++
		return nil, fsaccess.ErrDenied
	}
	if r.budget <= 0 {
		return nil, errBudget
	}
	file, _, err := dir.OpenAt(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	r.budget -= int64(len(data))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		if whole {
			return nil, errors.New("larger than allowed")
		}
		data = data[:limit]
	}
	return data, nil
}

// kindOfPath: what lies at a path on the host, without following a link at its end.
func (r *cmsReader) kindOfPath(path string) (fsaccess.Info, bool) {
	info, err := r.f.files.Stat(r.f.full(path))
	return info, err == nil
}

// place resolves a directory below an installation: its real path, and whether a link on its
// way leaves the installation (state.inside). A missing one is not there (ok false, outside false).
func (r *cmsReader) place(path string, state *installationState) (real string, ok, outside bool) {
	info, exists := r.kindOfPath(path)
	if !exists {
		return "", false, false
	}
	if info.Mode&fs.ModeSymlink == 0 {
		return path, info.IsDir, false
	}
	real, resolved := r.f.resolve(path)
	if !resolved || !state.inside(real) {
		return "", false, true
	}
	target, exists := r.kindOfPath(real)
	return real, exists && target.IsDir, false
}

// entry: one name in a directory of extensions, as it is found.
type entry struct {
	name   string
	real   string // the real path of a folder or file within the installation
	folder bool
	file   bool
	// outside: a link whose real path leaves the installation.
	outside bool
}

// entries lists a directory of extensions: folders and regular files, links resolved within
// the installation. more: names beyond the listing that could be extensions, counted.
func (r *cmsReader) entries(dirReal string, state *installationState) ([]entry, int, error) {
	dir, err := r.f.files.OpenCMSDir(r.f.rootDir(), dirReal)
	if err != nil {
		return nil, 0, err
	}
	names, more, err := dir.Names(maxDirNames)
	dir.Close()
	if err != nil {
		return nil, 0, err
	}
	state.readIn(dirReal)
	var list []entry
	for _, name := range names {
		if strings.HasPrefix(name, ".") {
			continue
		}
		path := filepath.Join(dirReal, name)
		info, exists := r.kindOfPath(path)
		if !exists {
			continue
		}
		item := entry{name: name, real: path}
		if info.Mode&fs.ModeSymlink != 0 {
			real, resolved := r.f.resolve(path)
			if !resolved || !state.inside(real) {
				item.outside = true
				list = append(list, item)
				continue
			}
			item.real = real
			if info, exists = r.kindOfPath(real); !exists {
				continue
			}
			state.readIn(real)
		}
		item.folder = info.IsDir
		item.file = info.Mode.IsRegular()
		if item.folder || item.file {
			list = append(list, item)
		}
	}
	return list, more, nil
}

// openFolder opens a folder of an extension for its files.
func (r *cmsReader) openFolder(real string) (fsaccess.Dir, error) {
	return r.f.files.OpenCMSDir(r.f.rootDir(), real)
}

// wordpressCore reads $wp_version from wp-includes/version.php of a root.
func (r *cmsReader) wordpressCore(root string) (*cms.Core, error) {
	dir, err := r.openFolder(filepath.Join(root, "wp-includes"))
	if err != nil {
		return &cms.Core{}, err
	}
	defer dir.Close()
	data, err := r.read(dir, "version.php", cms.MaxHeaderBytes, false)
	if err != nil {
		return &cms.Core{}, err
	}
	core := &cms.Core{}
	if match := wpVersion.FindSubmatch(data); match != nil {
		core.Version = cms.Version(string(match[1]))
	}
	return core, nil
}

// pluginFolder reads the header of a plugin folder: <folder>.php first, then the other PHP
// files in the order of their bytes, at most cms.MaxFolderFiles.
func (r *cmsReader) pluginFolder(real, folder string) (header bool, version, updateURI string) {
	dir, err := r.openFolder(real)
	if err != nil {
		return false, "", ""
	}
	defer dir.Close()
	names, more, err := dir.Names(maxDirNames)
	if err != nil {
		return false, "", ""
	}
	var php []string
	own := folder + ".php"
	for _, name := range names {
		if strings.HasSuffix(name, ".php") && !strings.HasPrefix(name, ".") && name != own {
			php = append(php, name)
		}
	}
	for _, name := range names {
		if name == own {
			php = append([]string{own}, php...)
		}
	}
	unread := more > 0
	var headers []cms.FileHeader
	for index, name := range php {
		if index == cms.MaxFolderFiles {
			unread = true
			break
		}
		data, err := r.read(dir, name, cms.MaxHeaderBytes, false)
		if err != nil {
			unread = true
			continue
		}
		values := cms.Headers(data, "Plugin Name", "Version", "Update URI")
		if values["Plugin Name"] == "" {
			continue
		}
		headers = append(headers, cms.FileHeader{Name: name, Version: cms.Version(values["Version"]), UpdateURI: cms.ClassifyUpdateURI(values["Update URI"])})
	}
	header, version, updateURI, _ = cms.FolderHeader(folder, headers, unread)
	return header, version, updateURI
}

// pluginFile reads the header of a plugin of one file. readable is false when the file could
// not be read (refused by its name, a link, unreadable).
func (r *cmsReader) pluginFile(real string) (header bool, version, updateURI string, readable bool) {
	dir, err := r.openFolder(filepath.Dir(real))
	if err != nil {
		return false, "", "", false
	}
	defer dir.Close()
	data, err := r.read(dir, filepath.Base(real), cms.MaxHeaderBytes, false)
	if err != nil {
		return false, "", "", false
	}
	values := cms.Headers(data, "Plugin Name", "Version", "Update URI")
	if values["Plugin Name"] == "" {
		return false, "", "", true
	}
	return true, cms.Version(values["Version"]), cms.ClassifyUpdateURI(values["Update URI"]), true
}

// installationState collects what makes an installation not read completely.
type installationState struct {
	installation *cms.Installation
	partial      bool
	reasons      []string
	// spent: the budget for reading ran out while this installation was read.
	spent    bool
	reported map[string]int // by kind, for the bounds
	names    map[string]bool
	// home: the directory of the installation (its application). released: the directories of
	// cms_content_dirs outside every application. A link whose real path ends in either counts
	// as inside; any other leaves the installation.
	home     string
	released []*namedDir
}

func (s *installationState) skip()       { s.installation.Skipped++ }
func (s *installationState) skipN(n int) { s.installation.Skipped += n }

// note keeps a reason once, in the order they come.
func (s *installationState) note(reason string) {
	for _, known := range s.reasons {
		if known == reason {
			return
		}
	}
	s.reasons = append(s.reasons, reason)
}

func (s *installationState) markPartial(reason string) {
	s.partial = true
	s.note(reason)
}

// inside: a real path stays within the installation or a released directory.
func (s *installationState) inside(real string) bool {
	if s.home != "" && within(real, s.home) {
		return true
	}
	for _, released := range s.released {
		if within(real, released.real) {
			return true
		}
	}
	return false
}

// readIn: a place of extensions or an extension was read at a real path; the released directory
// it lies in is used. An entry through which nothing is read is not.
func (s *installationState) readIn(real string) {
	if s.home != "" && within(real, s.home) {
		return
	}
	for _, released := range s.released {
		if within(real, released.real) {
			released.used = true
		}
	}
}

// budgetSpent: nothing more is read; what comes is counted.
func (s *installationState) budgetSpent(r *cmsReader) bool {
	if r.budget <= 0 {
		s.spent = true
	}
	return s.spent
}

func (s *installationState) finish() {
	if s.spent && s.installation.Skipped > 0 {
		s.note(cms.ReasonBudgetSpent)
	}
	switch {
	case s.partial:
		s.installation.Status = cms.StatusPartial
	case s.installation.Skipped > 0:
		s.installation.Status = cms.StatusTruncated
	default:
		s.installation.Status = cms.StatusRead
	}
	if s.installation.Status != cms.StatusRead {
		s.installation.Reasons = s.reasons
	}
	if s.installation.Skipped > cms.MaxSkipped {
		s.installation.Skipped = cms.MaxSkipped
	}
	sort.Slice(s.installation.Extensions, func(i, j int) bool {
		a, b := s.installation.Extensions[i], s.installation.Extensions[j]
		if a.Place != b.Place {
			return a.Place < b.Place
		}
		return a.Name < b.Name
	})
}

// full: the bound of a kind is reached; what comes is counted without being read.
func (s *installationState) full(kind string, bound int) bool { return s.reported[kind] >= bound }

// add reports an extension within the bounds; true if it was taken. A second extension of
// the same place and name (two Shopware folders with one plugin class) is counted, not reported.
func (s *installationState) add(extension cms.Extension, bound int) bool {
	key := extension.Place + "/" + extension.Name
	if s.reported[extension.Kind] >= bound || s.names[key] {
		s.skip()
		return false
	}
	s.reported[extension.Kind]++
	s.names[key] = true
	s.installation.Extensions = append(s.installation.Extensions, extension)
	return true
}

func newState(system string, released []*namedDir) *installationState {
	return &installationState{
		installation: &cms.Installation{CMS: system, Extensions: []cms.Extension{}},
		reported:     map[string]int{}, names: map[string]bool{}, released: released,
	}
}

// wordpressPlugins reads plugins or mu-plugins: folders, and files with a header (in
// mu-plugins every PHP file, with a header or without).
func (r *cmsReader) wordpressPlugins(state *installationState, dirReal, place string) {
	list, more, err := r.entries(dirReal, state)
	if err != nil {
		state.markPartial(cms.ReasonPlaceUnreadable)
		return
	}
	state.skipN(more)
	for _, item := range list {
		if state.budgetSpent(r) {
			state.skip()
			continue
		}
		switch {
		case item.outside:
			// A plugin folder as a link out of the installation: not read, counted.
			state.skip()
		case item.folder:
			if !cms.NamePattern.MatchString(item.name) || state.full(cms.ExtensionPlugin, cms.MaxPlugins) {
				state.skip()
				continue
			}
			header, version, updateURI := r.pluginFolder(item.real, item.name)
			state.add(cms.Extension{
				Kind: cms.ExtensionPlugin, Place: place, Name: item.name, Form: cms.FormFolder,
				Header: header, Version: version, UpdateURI: updateURI,
			}, cms.MaxPlugins)
		case item.file && strings.HasSuffix(item.name, ".php") && state.full(cms.ExtensionPlugin, cms.MaxPlugins):
			// Whether it is a plugin is not known: it may be one more that is not reported.
			state.skip()
		case item.file && strings.HasSuffix(item.name, ".php"):
			header, version, updateURI, readable := r.pluginFile(item.real)
			switch {
			case !readable && place == cms.PlacePlugins:
				// Whether it is a plugin is not known: it may be one that is not reported.
				state.skip()
				continue
			case !header && place == cms.PlacePlugins:
				continue // index.php and the like: no plugin
			case !cms.NamePattern.MatchString(item.name):
				state.skip()
				continue
			}
			state.add(cms.Extension{
				Kind: cms.ExtensionPlugin, Place: place, Name: item.name, Form: cms.FormFile,
				Header: header, Version: version, UpdateURI: updateURI,
			}, cms.MaxPlugins)
		}
	}
}

// wordpressThemes reads themes/*/style.css.
func (r *cmsReader) wordpressThemes(state *installationState, dirReal string) {
	list, more, err := r.entries(dirReal, state)
	if err != nil {
		state.markPartial(cms.ReasonPlaceUnreadable)
		return
	}
	state.skipN(more)
	for _, item := range list {
		switch {
		case state.budgetSpent(r), item.outside:
			state.skip()
			continue
		case !item.folder:
			continue
		case !cms.NamePattern.MatchString(item.name), state.full(cms.ExtensionTheme, cms.MaxThemes):
			state.skip()
			continue
		}
		extension := cms.Extension{Kind: cms.ExtensionTheme, Place: cms.PlaceThemes, Name: item.name}
		if dir, err := r.openFolder(item.real); err == nil {
			if data, err := r.read(dir, "style.css", cms.MaxHeaderBytes, false); err == nil {
				values := cms.Headers(data, "Theme Name", "Version", "Update URI")
				if values["Theme Name"] != "" {
					extension.Header = true
					extension.Version = cms.Version(values["Version"])
					extension.UpdateURI = cms.ClassifyUpdateURI(values["Update URI"])
				}
			}
			dir.Close()
		}
		state.add(extension, cms.MaxThemes)
	}
}

// wordpressContent reads the places of a content directory: plugins, mu-plugins, themes. A
// place that is a link out of the installation makes the installation partial; what lies inside
// is reported.
func (r *cmsReader) wordpressContent(state *installationState, content string) {
	for _, place := range []string{cms.PlacePlugins, cms.PlaceMustUse, cms.PlaceThemes} {
		real, ok, outside := r.place(filepath.Join(content, place), state)
		switch {
		case outside:
			state.markPartial(cms.ReasonLinkOutside)
			continue
		case !ok:
			continue
		case place == cms.PlaceThemes:
			r.wordpressThemes(state, real)
		default:
			r.wordpressPlugins(state, real, place)
		}
	}
}

// shopware reads custom/plugins, custom/static-plugins and custom/apps of an installation.
func (r *cmsReader) shopware(installation string, released []*namedDir) *cms.Installation {
	state := newState(cms.Shopware, released)
	state.home = installation
	custom, ok, outside := r.place(filepath.Join(installation, "custom"), state)
	if outside {
		state.markPartial(cms.ReasonLinkOutside)
	}
	if ok {
		for _, place := range [][2]string{{"plugins", cms.PlaceCustomPlugins}, {"static-plugins", cms.PlaceStaticPlugins}, {"apps", cms.PlaceApps}} {
			real, ok, outside := r.place(filepath.Join(custom, place[0]), state)
			if outside {
				state.markPartial(cms.ReasonLinkOutside)
				continue
			}
			if ok {
				r.shopwarePlace(state, real, place[1])
			}
		}
	}
	state.finish()
	return state.installation
}

func kindOfShopwarePlace(place string) string {
	if place == cms.PlaceApps {
		return cms.ExtensionApp
	}
	return cms.ExtensionPlugin
}

var pluginClassPattern = regexp.MustCompile(`^\\?[A-Za-z_][A-Za-z0-9_]*(\\[A-Za-z_][A-Za-z0-9_]*)*$`)

func (r *cmsReader) shopwarePlace(state *installationState, dirReal, place string) {
	list, more, err := r.entries(dirReal, state)
	if err != nil {
		state.markPartial(cms.ReasonPlaceUnreadable)
		return
	}
	state.skipN(more)
	for _, item := range list {
		switch {
		case state.budgetSpent(r), item.outside:
			state.skip()
			continue
		case !item.folder:
			continue
		case !cms.NamePattern.MatchString(item.name), state.full(kindOfShopwarePlace(place), cms.MaxShopwareExtensions):
			state.skip()
			continue
		}
		extension := cms.Extension{Kind: cms.ExtensionPlugin, Place: place, Name: item.name}
		dir, err := r.openFolder(item.real)
		if place == cms.PlaceApps {
			extension.Kind = cms.ExtensionApp
			if err == nil {
				name, version, ok := r.manifest(dir)
				switch {
				case ok && name != item.name:
					// The name of an app is its folder; another one is counted and left out.
					dir.Close()
					state.skip()
					continue
				case ok:
					extension.Header, extension.Version = true, version
				}
			}
		} else if err == nil {
			r.composerPlugin(dir, &extension)
		}
		if err == nil {
			dir.Close()
		}
		state.add(extension, cms.MaxShopwareExtensions)
	}
}

// composerPlugin reads composer.json of a Shopware plugin: its name, version, type and plugin
// class; nothing else of it is kept.
func (r *cmsReader) composerPlugin(dir fsaccess.Dir, extension *cms.Extension) {
	data, err := r.read(dir, "composer.json", cms.MaxManifestBytes, true)
	if err != nil {
		return
	}
	var meta struct {
		Name    string                     `json:"name"`
		Type    string                     `json:"type"`
		Version string                     `json:"version"`
		Extra   map[string]json.RawMessage `json:"extra"`
	}
	if json.Unmarshal(data, &meta) != nil || meta.Type != "shopware-platform-plugin" {
		return
	}
	extension.Header = true
	extension.Version = cms.Version(meta.Version)
	if cms.ComposerNamePattern.MatchString(meta.Name) {
		extension.ComposerName = meta.Name
	}
	var class string
	if raw, ok := meta.Extra["shopware-plugin-class"]; ok && json.Unmarshal(raw, &class) == nil && len(class) <= 200 && pluginClassPattern.MatchString(class) {
		technical := class[strings.LastIndex(class, `\`)+1:]
		if cms.NamePattern.MatchString(technical) {
			extension.Name = technical
		}
	}
}

// manifest reads meta/name and meta/version of manifest.xml of a Shopware app. Entities are not
// resolved (a document that uses one does not read).
func (r *cmsReader) manifest(dir fsaccess.Dir) (name, version string, ok bool) {
	data, err := r.read(dir, "manifest.xml", cms.MaxManifestBytes, true)
	if err != nil {
		return "", "", false
	}
	var document struct {
		XMLName xml.Name `xml:"manifest"`
		Meta    struct {
			Name    string `xml:"name"`
			Version string `xml:"version"`
		} `xml:"meta"`
	}
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	decoder.Strict = true
	if decoder.Decode(&document) != nil {
		return "", "", false
	}
	return strings.TrimSpace(document.Meta.Name), cms.Version(strings.TrimSpace(document.Meta.Version)), true
}

// foundDir is a candidate the discovery keeps: what lies in it, and the installations of CMS
// that belong to it.
type foundDir struct {
	marker    string
	c         candidate
	real      string
	info      fsaccess.Info
	lockfiles map[string]string
	ids       map[string]FileID
	size      int64
	lock      lockSummary
	// wordpressRoots: real paths of the roots of WordPress the candidate reaches (itself, wp/,
	// wordpress/, web/wp/), with how: the candidate itself or a directory below it.
	wordpressRoots []reachedRoot
	installations  []cms.Installation
}

type reachedRoot struct {
	real  string
	below bool
}

// wordpressRootPlaces: where a root of WordPress lies relative to a candidate.
var wordpressRootPlaces = []string{"", "wp", "wordpress", "web/wp"}

// wordpressRoots: the roots of WordPress a candidate reaches, a root being a directory with
// wp-includes/version.php as a regular file. A root below the candidate must stay within it.
func (f *finder) wordpressRoots(dir string, reserved bool) []reachedRoot {
	var roots []reachedRoot
	for _, place := range wordpressRootPlaces {
		path := dir
		if place != "" {
			path = filepath.Join(dir, place)
		}
		real, ok := f.resolve(path)
		if !ok || !within(real, dir) {
			continue
		}
		info, err := f.files.Stat(f.full(filepath.Join(real, "wp-includes", "version.php")))
		if reserved && err != nil && !errors.Is(err, fs.ErrNotExist) {
			f.cmsGaps++
		}
		if err != nil || !info.Mode.IsRegular() {
			continue
		}
		roots = append(roots, reachedRoot{real: real, below: place != ""})
	}
	return roots
}

// exists: something lies at the path on the host (a link counts, whatever it leads to).
func (f *finder) exists(path string) bool {
	_, err := f.files.Stat(f.full(path))
	return err == nil
}

// holdsAny: the directory holds one of the names.
func (f *finder) holdsAny(dir string, names ...string) bool {
	for _, name := range names {
		if f.exists(filepath.Join(dir, name)) {
			return true
		}
	}
	return false
}

// deepest: the candidate with the longest real path among those that pass.
func deepest(list []*foundDir, pass func(*foundDir) bool) *foundDir {
	var best *foundDir
	for _, here := range list {
		if pass(here) && (best == nil || len(here.real) > len(best.real)) {
			best = here
		}
	}
	return best
}

// Statuses of an entry of cms_content_dirs in the list of the discovery: used, or why it had no
// effect. Never a path.
const (
	ContentDirUsed = "used"
	// ContentDirNotFound: missing, not a directory, or a link the discovery cannot follow.
	ContentDirNotFound = "not_found"
	// ContentDirNoInstallation: no link of an installation ends in it, it lies in no application
	// with WordPress, and its pair meets no installation.
	ContentDirNoInstallation = "no_installation"
	// ContentDirAmbiguous: the root of its pair meets more than one installation.
	ContentDirAmbiguous = "ambiguous"
	// ContentDirCMSOff: discovery_cms_off; no CMS is read.
	ContentDirCMSOff = "cms_off"
)

// namedDir is an entry of cms_content_dirs as the discovery takes it. In a found application it
// is that application's content directory, as before. Outside every application it is a
// released directory: a link of an installation that ends in it counts as inside, and its pair
// names the installation whose content directory it is.
type namedDir struct {
	real string
	// pair: the entry names a root; rootReal is its real path, pairRoot the root of the one
	// installation of WordPress it meets, pairApp the candidate it meets (nil: the root itself).
	pair     bool
	rootReal string
	pairRoot string
	pairApp  *foundDir
	inApp    bool
	used     bool
	status   string // set when the entry can have no effect
}

// namedDirs resolves the entries of cms_content_dirs.
func (f *finder) namedDirs(kept []*foundDir, reader *cmsReader) []*namedDir {
	var named []*namedDir
	for _, entry := range f.options.CMSContentDirs {
		d := &namedDir{pair: entry.Root != ""}
		named = append(named, d)
		real, ok := f.resolve(filepath.Clean(entry.Content))
		if info, exists := reader.kindOfPath(real); !ok || !exists || !info.IsDir {
			d.status = ContentDirNotFound
			continue
		}
		d.real = real
		if d.pair {
			if d.rootReal, ok = f.resolve(filepath.Clean(entry.Root)); !ok {
				d.status = ContentDirNotFound
				continue
			}
		}
		for _, here := range kept {
			d.inApp = d.inApp || within(real, here.real)
		}
	}
	return named
}

// released: the named directories outside every application.
func released(named []*namedDir) []*namedDir {
	var list []*namedDir
	for _, d := range named {
		if d.status == "" && !d.inApp {
			list = append(list, d)
		}
	}
	return list
}

// cmsScan is what the reading of all installations shares.
type cmsScan struct {
	reader   *cmsReader
	named    []*namedDir
	released []*namedDir
	// roots: the real paths of every root of WordPress found.
	roots map[string]bool
}

// cmsInstallations finds the installations of WordPress and Shopware among the kept candidates
// and reads them. A root of WordPress counts once by device and inode, over however many
// candidates or links it is reached. It returns the candidates, with one more where an
// application holds a second installation of WordPress (that one becomes an application of its
// own at its root), and the status of each entry of cms_content_dirs.
func (f *finder) cmsInstallations(kept []*foundDir, reader *cmsReader) ([]*foundDir, []string) {
	type root struct {
		real       string
		reaching   []reachedRoot
		by         []*foundDir
		candidates []*foundDir
	}
	roots := map[[2]uint64]*root{}
	var order [][2]uint64
	for _, here := range kept {
		for _, reached := range here.wordpressRoots {
			info, err := f.files.Stat(f.full(reached.real))
			if err != nil {
				continue
			}
			id := [2]uint64{info.Dev, info.Ino}
			if roots[id] == nil {
				roots[id] = &root{real: reached.real}
				order = append(order, id)
			}
			roots[id].reaching = append(roots[id].reaching, reached)
			roots[id].by = append(roots[id].by, here)
		}
	}
	sort.Slice(order, func(i, j int) bool { return roots[order[i]].real < roots[order[j]].real })
	scan := &cmsScan{reader: reader, named: f.namedDirs(kept, reader), roots: map[string]bool{}}
	scan.released = released(scan.named)
	for _, id := range order {
		r := roots[id]
		scan.roots[r.real] = true
		// A candidate that is the root itself, where another reaches it as wp/, wordpress/ or
		// web/wp/, is part of that installation, not its application.
		below := false
		for _, reached := range r.reaching {
			below = below || reached.below
		}
		for index, here := range r.by {
			if below && !r.reaching[index].below {
				continue
			}
			r.candidates = append(r.candidates, here)
		}
	}
	// A pair belongs to the one installation whose root or application its root is.
	for _, d := range scan.named {
		if !d.pair || d.status != "" {
			continue
		}
		hits := 0
		for _, id := range order {
			r := roots[id]
			var app *foundDir
			for _, here := range r.candidates {
				if here.real == d.rootReal {
					app = here
				}
			}
			if r.real == d.rootReal || app != nil {
				hits++
				d.pairRoot, d.pairApp = r.real, app
			}
		}
		switch {
		case hits == 0:
			d.status = ContentDirNoInstallation
		case hits > 1:
			d.status, d.pairRoot, d.pairApp = ContentDirAmbiguous, "", nil
		}
	}
	type read struct {
		app   *foundDir
		state *installationState
	}
	var installations []read
	taken := map[*foundDir]bool{}
	for _, id := range order {
		r := roots[id]
		app, state := f.wordpress(r.real, r.candidates, scan)
		if app == nil {
			continue
		}
		if taken[app] {
			// A second root for one application: it becomes an application of its own.
			info, err := f.files.Stat(f.full(r.real))
			if err != nil {
				continue
			}
			own := &foundDir{c: candidate{dir: r.real, root: app.c.root, origin: app.c.origin, person: app.c.person}, real: r.real, info: info}
			kept = append(kept, own)
			app = own
		}
		taken[app] = true
		installations = append(installations, read{app, state})
	}
	for _, done := range installations {
		done.state.finish()
		done.app.installations = append(done.app.installations, *done.state.installation)
	}
	for _, here := range kept {
		if here.lock.WordPressCore && !hasCMS(here, cms.WordPress) {
			// The lockfile names a core of WordPress whose root was not found.
			state := newState(cms.WordPress, nil)
			state.markPartial(cms.ReasonCoreNotFound)
			state.finish()
			here.installations = append(here.installations, *state.installation)
		}
		if here.lock.ShopwareCore != "" {
			here.installations = append(here.installations, *reader.shopware(here.real, scan.released))
		}
	}
	statuses := make([]string, 0, len(scan.named))
	for _, d := range scan.named {
		switch {
		case d.status != "":
			statuses = append(statuses, d.status)
		case d.used:
			statuses = append(statuses, ContentDirUsed)
		default:
			statuses = append(statuses, ContentDirNoInstallation)
		}
	}
	return kept, statuses
}

func hasCMS(here *foundDir, system string) bool {
	for _, installation := range here.installations {
		if installation.CMS == system {
			return true
		}
	}
	return false
}

// wordpress reads one installation of WordPress at its root: the core, the content directory
// and its extensions, and the application it belongs to. The state is finished by the caller.
func (f *finder) wordpress(root string, candidates []*foundDir, scan *cmsScan) (*foundDir, *installationState) {
	if len(candidates) == 0 {
		return nil, nil
	}
	reader := scan.reader
	state := newState(cms.WordPress, scan.released)
	state.installation.Root = root
	core, err := reader.wordpressCore(root)
	state.installation.Core = core
	switch {
	case errors.Is(err, errBudget):
		state.spent = true
		state.markPartial(cms.ReasonBudgetSpent)
	case err != nil:
		state.markPartial(cms.ReasonCoreUnreadable)
	}
	// Bedrock and other projects with Composer: the candidate whose lockfile names the core.
	bedrock := deepest(candidates, func(here *foundDir) bool { return here.lock.WordPressCore })
	var app *foundDir
	content := ""
	// 1. The pair of cms_content_dirs that meets this installation, wherever its content lies.
	for _, named := range scan.named {
		if named.status == "" && named.pairRoot == root {
			content, app, named.used = named.real, named.pairApp, true
			break
		}
	}
	// 2. A content directory the administrator named, below one of the candidates.
	for _, named := range scan.named {
		if content != "" {
			break
		}
		if named.status != "" || named.pair || !named.inApp {
			continue
		}
		owner := bedrock
		if owner == nil || !within(named.real, owner.real) {
			owner = deepest(candidates, func(here *foundDir) bool { return within(named.real, here.real) })
		}
		if owner != nil {
			content, app, named.used = named.real, owner, true
		}
	}
	// 3. Bedrock: web/app with plugins, themes or mu-plugins, when the core lies in web/wp.
	if content == "" {
		for _, here := range candidates {
			if wp, ok := f.resolve(filepath.Join(here.real, "web", "wp")); !ok || wp != root {
				continue
			}
			web, ok := f.resolve(filepath.Join(here.real, "web", "app"))
			if ok && within(web, here.real) && f.holdsAny(web, "plugins", "themes", "mu-plugins") {
				content, app = web, here
				if bedrock != nil {
					app = bedrock
				}
				break
			}
		}
	}
	// 4. wp-content of the root, or of a candidate above it. Two that hold plugins or themes:
	// which one WordPress loads stands in wp-config.php, which is never read. One that is the
	// wp-content of another root of WordPress is that one's: both cores do not report it.
	if content == "" {
		var places, holding []string
		add := func(path string) {
			for _, known := range places {
				if known == path {
					return
				}
			}
			if f.exists(path) {
				places = append(places, path)
				if f.holdsAny(path, "plugins", "themes") {
					holding = append(holding, path)
				}
			}
		}
		add(filepath.Join(root, "wp-content"))
		for _, here := range candidates {
			if here.real != root && within(root, here.real) {
				add(filepath.Join(here.real, "wp-content"))
			}
		}
		switch {
		case len(holding) > 1:
			state.markPartial(cms.ReasonTwoContentDirs)
		case len(holding) == 1:
			content = holding[0]
		case len(places) > 0:
			content = places[0]
		default:
			state.markPartial(cms.ReasonNoContentDir)
		}
		if owner := filepath.Dir(content); content != "" && owner != root && scan.roots[owner] {
			state.markPartial(cms.ReasonContentShared)
			content = ""
		}
	}
	switch {
	case bedrock != nil:
		app = bedrock
	case app == nil && content != "":
		app = deepest(candidates, func(here *foundDir) bool { return within(content, here.real) })
	}
	if app == nil {
		app = deepest(candidates, func(*foundDir) bool { return true })
	}
	state.home = app.real
	if content != "" {
		real, ok, outside := reader.place(content, state)
		switch {
		case outside:
			state.markPartial(cms.ReasonLinkOutside)
		case ok:
			state.installation.Content = real
			reader.wordpressContent(state, real)
		default:
			state.markPartial(cms.ReasonNoContentDir)
		}
	}
	return app, state
}
