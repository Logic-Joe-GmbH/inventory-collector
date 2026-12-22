// Package cms holds what the discovery and the run share about the extensions of a content
// management system (WordPress, Shopware): the form of what the discovery writes and the run
// reads, and the rules for the headers of WordPress. Pure functions: no file, no network.
//
// From a header only three things leave this package: whether there is one, the version in the
// form of a version, and the class of the header Update URI. The address in Update URI, names,
// descriptions, authors and every other part of a file stay here.
package cms

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// The systems and what the discovery reports of them.
const (
	WordPress = "wordpress"
	Shopware  = "shopware"

	ExtensionPlugin = "plugin"
	ExtensionTheme  = "theme"
	ExtensionApp    = "app"

	PlacePlugins       = "plugins"
	PlaceMustUse       = "mu-plugins"
	PlaceThemes        = "themes"
	PlaceCustomPlugins = "custom-plugins"
	PlaceStaticPlugins = "static-plugins"
	PlaceApps          = "apps"

	FormFolder = "folder"
	FormFile   = "file"

	UpdateURIWordPressOrg = "wordpress.org"
	UpdateURIOther        = "other"

	// Status of the extensions of one installation (the target cms_extensions): read,
	// partial (a place was not looked at, or two places are possible), truncated (an
	// extension could not be reported).
	StatusRead      = "read"
	StatusPartial   = "partial"
	StatusTruncated = "truncated"

	// Reasons why a target is not read completely, as codes (never a path). The platform shows
	// them and, for link_outside, no_content_dir and two_content_dirs, cms_content_dirs as the
	// remedy.
	ReasonLinkOutside     = "link_outside"
	ReasonNoContentDir    = "no_content_dir"
	ReasonTwoContentDirs  = "two_content_dirs"
	ReasonCoreUnreadable  = "core_unreadable"
	ReasonCoreNotFound    = "core_not_found"
	ReasonPlaceUnreadable = "place_unreadable"
	// ReasonContentShared: a second core without a content directory of its own; the one it
	// would take belongs to the root of another core.
	ReasonContentShared = "content_shared"
	// ReasonBudgetSpent: the budget of the discovery for reading was spent.
	ReasonBudgetSpent = "budget_spent"
	// ReasonContentDirUnused, at the target discovery: an entry of cms_content_dirs has no effect.
	ReasonContentDirUnused = "content_dir_unused"
	// MaxReasons bounds the reasons of one installation.
	MaxReasons = 16

	// FileVersion is the version of the file of extensions the discovery writes.
	FileVersion = 1
	// MaxFileBytes bounds that file.
	MaxFileBytes = 4 << 20
)

// Bounds of one installation; beyond them the target is truncated, with the number.
const (
	MaxPlugins            = 1000
	MaxThemes             = 300
	MaxShopwareExtensions = 300
	// MaxFolderFiles: PHP files of one plugin folder read for its header (<folder>.php first).
	MaxFolderFiles = 50
	// MaxHeaderBytes: what WordPress reads of a file for its header (get_file_data).
	MaxHeaderBytes = 8 << 10
	// MaxManifestBytes: composer.json of a Shopware plugin, manifest.xml of an app.
	MaxManifestBytes = 256 << 10
	// MaxSkipped bounds the number a target reports as left out.
	MaxSkipped = 1_000_000
)

var (
	// NamePattern: the form of a name as found (folder, file with .php, technical name) that may
	// leave the host. Anything else is counted and left out.
	NamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	// VersionPattern: something of the form of a version and nothing else. Numbers separated by
	// dots, at least two, then at most two short suffixes made of a known word and a few digits
	// ("10.1.34", "9.0.0.M1", "2.4.58-1", "8.0.0-rc2"). Passwords, tokens and hashes do not have
	// this form.
	VersionPattern = regexp.MustCompile(
		`^[0-9]{1,5}(\.[0-9]{1,8}){1,4}([.+~_-]?(alpha|beta|rc|RC|M|GA|ga|Final|final|RELEASE|release|SP|sp|p|patch|build|b|a|pre|dev|LTS|lts)?[0-9]{0,4}){0,2}$`)
	// ComposerNamePattern: the name of a Composer package (vendor/project).
	ComposerNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9_.-]*[a-z0-9])?/[a-z0-9]([a-z0-9_.-]*[a-z0-9])?$`)
)

// IsVersion: the text has the form of a version, at most 40 characters.
func IsVersion(text string) bool { return len(text) <= 40 && VersionPattern.MatchString(text) }

// Version returns the text if it has the form of a version, else "" (version unknown).
func Version(text string) string {
	if IsVersion(text) {
		return text
	}
	return ""
}

// Extension is one extension as found on the disk.
type Extension struct {
	Kind  string `json:"kind"`
	Place string `json:"place"`
	// Name as found: the folder, the file with .php, the technical name of Shopware.
	Name string `json:"name"`
	// Form: folder or file, for plugins of WordPress only.
	Form string `json:"form,omitempty"`
	// Header: a header (or composer.json, manifest.xml) was read; without one the code still lies there.
	Header bool `json:"header"`
	// Version: empty for unknown.
	Version string `json:"version,omitempty"`
	// UpdateURI: the class of the header Update URI, never the address.
	UpdateURI    string `json:"update_uri,omitempty"`
	ComposerName string `json:"composer_name,omitempty"`
}

// Core is the core of WordPress as read from wp-includes/version.php.
type Core struct {
	// Version: empty for unknown (a development state, or no version in the form).
	Version string `json:"version,omitempty"`
}

// Installation is one installation of a CMS in a found application.
type Installation struct {
	CMS     string `json:"cms"`
	Status  string `json:"status"`
	Skipped int    `json:"skipped,omitempty"`
	// Core: for WordPress, when its version file was found; Shopware has its core in the lockfile.
	Core       *Core       `json:"core,omitempty"`
	Extensions []Extension `json:"extensions"`
	// Reasons say why an installation is not read completely, as codes; never a path.
	Reasons []string `json:"reasons,omitempty"`
	// Root and Content: the real paths of the root of WordPress and of the content directory
	// read, for the tests of the discovery. Never written: no path leaves the host.
	Root    string `json:"-"`
	Content string `json:"-"`
}

// File is what the discovery writes per found application and the run reads.
type File struct {
	Version       int            `json:"version"`
	Installations []Installation `json:"installations"`
}

var reasonPattern = regexp.MustCompile(`^[a-z_]{1,40}$`)

// places of each system and the kind of extension each holds.
var placeKind = map[string]map[string]string{
	WordPress: {PlacePlugins: ExtensionPlugin, PlaceMustUse: ExtensionPlugin, PlaceThemes: ExtensionTheme},
	Shopware:  {PlaceCustomPlugins: ExtensionPlugin, PlaceStaticPlugins: ExtensionPlugin, PlaceApps: ExtensionApp},
}

// ErrInvalid: the file does not have its form.
var ErrInvalid = errors.New("the file of CMS extensions is not valid")

// Decode reads the file strictly: unknown members, other values or names outside their form
// refuse it as a whole.
func Decode(data []byte) (File, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var file File
	if err := decoder.Decode(&file); err != nil || file.Version != FileVersion {
		return File{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, installation := range file.Installations {
		if err := installation.check(); err != nil || seen[installation.CMS] {
			return File{}, ErrInvalid
		}
		seen[installation.CMS] = true
	}
	return file, nil
}

func (i Installation) check() error {
	places, known := placeKind[i.CMS]
	switch {
	case !known:
		return ErrInvalid
	case i.Status != StatusRead && i.Status != StatusPartial && i.Status != StatusTruncated:
		return ErrInvalid
	case i.Skipped < 0 || i.Skipped > MaxSkipped:
		return ErrInvalid
	case len(i.Reasons) > MaxReasons:
		return ErrInvalid
	case i.Core != nil && (i.CMS != WordPress || i.Core.Version != "" && !IsVersion(i.Core.Version)):
		return ErrInvalid
	case len(i.Extensions) > MaxPlugins+MaxThemes+MaxShopwareExtensions:
		return ErrInvalid
	}
	for _, reason := range i.Reasons {
		if !reasonPattern.MatchString(reason) {
			return ErrInvalid
		}
	}
	seen := map[string]bool{}
	for _, extension := range i.Extensions {
		kind, known := places[extension.Place]
		key := extension.Place + "/" + extension.Name
		switch {
		case !known || extension.Kind != kind || seen[key] || !NamePattern.MatchString(extension.Name):
			return ErrInvalid
		case extension.Version != "" && !IsVersion(extension.Version):
			return ErrInvalid
		case extension.UpdateURI != "" && (i.CMS != WordPress || extension.UpdateURI != UpdateURIWordPressOrg && extension.UpdateURI != UpdateURIOther):
			return ErrInvalid
		case extension.ComposerName != "" && (i.CMS != Shopware || !ComposerNamePattern.MatchString(extension.ComposerName)):
			return ErrInvalid
		}
		wordPressPlugin := i.CMS == WordPress && kind == ExtensionPlugin
		switch {
		case wordPressPlugin && extension.Form != FormFolder && extension.Form != FormFile:
			return ErrInvalid
		case !wordPressPlugin && extension.Form != "":
			return ErrInvalid
		case extension.Form == FormFile && !strings.HasSuffix(extension.Name, ".php"):
			return ErrInvalid
		}
		seen[key] = true
	}
	return nil
}

// --- headers of WordPress ---------------------------------------------------

// Headers reads the named headers from the beginning of a file as WordPress does
// (get_file_data): the first MaxHeaderBytes, line by line; a line may begin with "<?php" and
// with any of " \t/*#@" before the name; the name is compared without regard to case and is
// followed by a colon; the value ends before "*/" or "?>" and is trimmed. The first line that
// names a header wins.
func Headers(data []byte, names ...string) map[string]string {
	if len(data) > MaxHeaderBytes {
		data = data[:MaxHeaderBytes]
	}
	text := strings.ReplaceAll(string(data), "\r", "\n")
	found := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		rest := line
		if trimmed := strings.TrimLeft(rest, " \t"); strings.HasPrefix(trimmed, "<?php") {
			rest = trimmed[len("<?php"):]
		}
		rest = strings.TrimLeft(rest, " \t/*#@")
		for _, name := range names {
			if _, done := found[name]; done || len(rest) <= len(name) || rest[len(name)] != ':' || !strings.EqualFold(rest[:len(name)], name) {
				continue
			}
			found[name] = cleanHeaderValue(rest[len(name)+1:])
		}
	}
	return found
}

// cleanHeaderValue: the value up to the end of a comment or of PHP, trimmed.
func cleanHeaderValue(value string) string {
	for _, end := range []string{"*/", "?>"} {
		if index := strings.Index(value, end); index >= 0 {
			value = value[:index]
		}
	}
	return strings.TrimSpace(value)
}

// ClassifyUpdateURI is the class of a value of the header Update URI: wordpress.org for the
// hosts wordpress.org and w.org exactly, other for any other value that is not empty (also
// "false"), "" for an empty one. A value without a colon that does not begin with "/", "#" or "?"
// is read with "http://" in front, as WordPress cleans an address (sanitize_url). The address
// itself is never returned.
func ClassifyUpdateURI(value string) string {
	text := strings.TrimSpace(value)
	if text == "" {
		return ""
	}
	address := text
	if !strings.Contains(text, ":") && !strings.ContainsRune("/#?", rune(text[0])) {
		address = "http://" + text
	}
	switch hostOf(address) {
	case "wordpress.org", "w.org":
		return UpdateURIWordPressOrg
	}
	return UpdateURIOther
}

var schemePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

func hostOf(address string) string {
	var rest string
	switch {
	case schemePattern.MatchString(address):
		rest = address[len(schemePattern.FindString(address)):]
	case strings.HasPrefix(address, "//"):
		rest = address[2:]
	default:
		return ""
	}
	authority := rest
	if index := strings.IndexAny(rest, "/?#"); index >= 0 {
		authority = rest[:index]
	}
	host := authority[strings.LastIndex(authority, "@")+1:]
	if index := strings.LastIndex(host, ":"); index >= 0 && strings.Trim(host[index+1:], "0123456789") == "" {
		host = host[:index]
	}
	return host
}

// FileHeader is what one PHP file of a plugin folder says, when it has a header (Plugin Name).
type FileHeader struct {
	Name      string
	Version   string // "" unknown
	UpdateURI string // "" none
}

// FolderHeader is the header of a plugin folder from its files with a header: the version of
// <folder>.php written exactly so; else, when every PHP file was read, of the only file with a
// header, else the version all share; else unknown. Update URI from the same file; else other
// when any file says other, else wordpress.org when any says so. moreUnread: PHP files of the
// folder were not read (more than MaxFolderFiles, refused or unreadable). file names the file
// the version comes from, "" for none.
func FolderHeader(folder string, headers []FileHeader, moreUnread bool) (header bool, version, updateURI, file string) {
	if len(headers) == 0 {
		return false, "", "", ""
	}
	for _, candidate := range headers {
		if candidate.Name == folder+".php" {
			return true, candidate.Version, candidate.UpdateURI, candidate.Name
		}
	}
	if !moreUnread && len(headers) == 1 {
		return true, headers[0].Version, headers[0].UpdateURI, headers[0].Name
	}
	shared := headers[0].Version
	for _, candidate := range headers[1:] {
		if candidate.Version != shared {
			shared = ""
		}
	}
	if moreUnread {
		shared = ""
	}
	for _, class := range []string{UpdateURIOther, UpdateURIWordPressOrg} {
		for _, candidate := range headers {
			if candidate.UpdateURI == class {
				return true, shared, class, ""
			}
		}
	}
	return true, shared, "", ""
}
