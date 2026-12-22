// Package fsaccess is the only way the collector reads files. Every read goes
// through an FS, so that a test can record exactly which paths were opened, and
// through a Guard, which refuses everything that is not named by the
// configuration or by the fixed list of the detection.
package fsaccess

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Info is what the collector needs to know about a file without opening it.
type Info struct {
	Mode    fs.FileMode
	UID     uint32
	GID     uint32
	Size    int64
	IsDir   bool
	ModTime time.Time
	// Dev and Ino name the file itself, whatever path leads to it; Nlink is the
	// number of its names, Blocks what it occupies in units of 512 bytes.
	Dev    uint64
	Ino    uint64
	Nlink  uint64
	Blocks int64
}

func infoOf(info fs.FileInfo) Info {
	result := Info{Mode: info.Mode(), Size: info.Size(), IsDir: info.IsDir(), ModTime: info.ModTime()}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		result.UID, result.GID = stat.Uid, stat.Gid
		result.Dev, result.Ino = uint64(stat.Dev), uint64(stat.Ino)
		result.Nlink, result.Blocks = uint64(stat.Nlink), int64(stat.Blocks)
	}
	return result
}

// InfoOf is what the collector knows about an opened file.
func InfoOf(info fs.FileInfo) Info { return infoOf(info) }

// Linker reads the target of a symbolic link without following it.
type Linker interface {
	Readlink(path string) (string, error)
}

// FS reads files. Paths are absolute.
type FS interface {
	// Open opens a regular file. A symbolic link as the last element is refused.
	Open(path string) (io.ReadCloser, error)
	Stat(path string) (Info, error)
	// ReadDir returns the names in a directory, sorted.
	ReadDir(path string) ([]string, error)
}

var (
	// ErrDenied marks a path the guard refuses.
	ErrDenied = errors.New("access denied by the collector")
	// ErrNotRegular marks a path that is not a regular file.
	ErrNotRegular = errors.New("not a regular file")
	// ErrTooLarge marks a file larger than a reader takes.
	ErrTooLarge = errors.New("file is too large")
)

// OS reads from the real file system.
type OS struct{}

func (OS) Open(path string) (io.ReadCloser, error) {
	// O_NOFOLLOW: a link placed where a lockfile is expected must not lead the
	// collector to another file. O_NONBLOCK: a FIFO must not block the run.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, ErrNotRegular
	}
	return file, nil
}

func (OS) Stat(path string) (Info, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Info{}, err
	}
	return infoOf(info), nil
}

// Readlink returns the target of a link as written in it.
func (OS) Readlink(path string) (string, error) { return os.Readlink(path) }

func (OS) ReadDir(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, nil
}

// Names that are never opened, whatever the configuration says.
var deniedAlways = []string{".env", ".env.*", "*.env"}

// Names the detection never opens: keys, certificates, credential stores, user lists.
var deniedForDetection = []string{
	"*.pem", "*.key", "*.crt", "*.cer", "*.der", "*.p12", "*.pfx", "*.jks", "*.keystore",
	"*.kdbx", "*.gpg", "*.asc", "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*",
	"authorized_keys*", "known_hosts*", "passwd*", "shadow*", "group", "gshadow*", "sudoers*",
	".htpasswd*", ".netrc", ".pgpass", ".my.cnf", "credentials*", "secrets*", "*.log",
	".git-credentials", "hostname", "hosts", ".npmrc", ".yarnrc*", "auth.json", ".pypirc", "pip.conf",
	"wp-config*.php", "localconfiguration.php", "settings.php", "env.php", "configuration.php",
}

func matchesAny(patterns []string, name string) bool {
	lower := strings.ToLower(name)
	for _, pattern := range patterns {
		if ok, _ := filepath.Match(pattern, lower); ok {
			return true
		}
	}
	return false
}

// dpkg stores package manifests such as passwd.list here. Never infer
// this exception from a basename, a directory suffix or a symlink source.
var dpkgList = regexp.MustCompile(`^/var/lib/dpkg/info/[a-z0-9][a-z0-9+.-]{1,127}(:[a-z0-9-]{1,32})?\.list$`)

func cmsConfiguration(file string) bool {
	return cmsConfigurationAt(filepath.Dir(file), filepath.Base(file))
}

func cmsConfigurationAt(dir, name string) bool {
	switch strings.ToLower(name) {
	case "config.php":
		return true
	case "additionalconfiguration.php":
		return strings.EqualFold(filepath.Base(dir), "typo3conf")
	case "additional.php":
		return strings.HasSuffix("/"+strings.ToLower(dir), "/config/system")
	case "settings.local.php":
		return strings.EqualFold(filepath.Base(filepath.Dir(dir)), "sites")
	}
	return false
}

// DeniedName reports whether a file of this name is never opened. With
// detection set, the stricter list for the detection applies.
func DeniedName(path string, detection bool) bool {
	name := filepath.Base(path)
	return matchesAny(deniedAlways, name) || detection && (cmsConfiguration(path) || matchesAny(deniedForDetection, name) && !dpkgList.MatchString(path))
}

// Guard lets through only what was allowed beforehand and records every path
// that was opened or listed.
type Guard struct {
	inner FS

	mu     sync.Mutex
	files  map[string]bool // path → detection (stricter name list)
	dirs   map[string]func(name string) bool
	opened []string
	listed []string
}

func NewGuard(inner FS) *Guard {
	return &Guard{inner: inner, files: map[string]bool{}, dirs: map[string]func(string) bool{}}
}

func clean(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%w: path is not absolute", ErrDenied)
	}
	return filepath.Clean(path), nil
}

// AllowCore allows a file the core needs (configuration, host token, state, CA
// bundle). Only the names that are never opened are refused.
func (g *Guard) AllowCore(path string) { g.allow(path, false) }

// AllowDetection allows a file for the detection.
func (g *Guard) AllowDetection(path string) { g.allow(path, true) }

func (g *Guard) allow(path string, detection bool) {
	cleaned, err := clean(path)
	if err != nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.files[cleaned] = detection
}

// AllowDir allows listing a directory and opening the files directly in it
// whose name the filter accepts. Used for the fixed directory of package indexes.
func (g *Guard) AllowDir(path string, accept func(name string) bool) {
	cleaned, err := clean(path)
	if err != nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dirs[cleaned] = accept
}

func (g *Guard) permitted(path string) (string, error) {
	cleaned, err := clean(path)
	if err != nil {
		return "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	detection, known := g.files[cleaned]
	if !known {
		accept, inDir := g.dirs[filepath.Dir(cleaned)]
		if !inDir || !accept(filepath.Base(cleaned)) {
			return "", fmt.Errorf("%w: not named by the configuration", ErrDenied)
		}
		detection = true
	}
	if DeniedName(cleaned, detection) {
		return "", fmt.Errorf("%w: files of this name are never opened", ErrDenied)
	}
	return cleaned, nil
}

func (g *Guard) Open(path string) (io.ReadCloser, error) {
	cleaned, err := g.permitted(path)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	g.opened = append(g.opened, cleaned)
	g.mu.Unlock()
	return g.inner.Open(cleaned)
}

// Stat is allowed for permitted files, permitted directories and the
// directories above a permitted file (the ownership check walks up to the root).
func (g *Guard) Stat(path string) (Info, error) {
	cleaned, err := clean(path)
	if err != nil {
		return Info{}, err
	}
	g.mu.Lock()
	_, isDir := g.dirs[cleaned]
	parent := false
	for file := range g.files {
		if cleaned == "/" || strings.HasPrefix(file, cleaned+"/") {
			parent = true
			break
		}
	}
	g.mu.Unlock()
	if !isDir && !parent {
		if _, err := g.permitted(cleaned); err != nil {
			return Info{}, err
		}
	}
	return g.inner.Stat(cleaned)
}

func (g *Guard) ReadDir(path string) ([]string, error) {
	cleaned, err := clean(path)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	_, ok := g.dirs[cleaned]
	if ok {
		g.listed = append(g.listed, cleaned)
	}
	g.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: directory is not on the fixed list", ErrDenied)
	}
	return g.inner.ReadDir(cleaned)
}

// Opened returns the paths that were opened, in order.
func (g *Guard) Opened() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.opened...)
}

// Listed returns the directories that were listed.
func (g *Guard) Listed() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.listed...)
}

// ReadLimited reads a whole file and fails if it is larger than limit bytes.
func ReadLimited(files FS, path string, limit int64) ([]byte, error) {
	file, err := files.Open(path)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	closeErr := file.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrTooLarge, limit)
	}
	return data, nil
}
