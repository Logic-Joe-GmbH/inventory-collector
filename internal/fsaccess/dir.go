//go:build linux

package fsaccess

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// Dir is a directory opened without following a link on the way to it. What
// lies in it is looked at and opened relative to the open directory, so that a
// directory swapped for a link afterwards does not lead elsewhere.
type Dir interface {
	// Info: the directory itself.
	Info() (Info, error)
	// StatAt looks at a file in the directory; a link is not followed.
	StatAt(name string) (Info, error)
	// OpenAt opens a regular file in the directory; a link is refused.
	OpenAt(name string) (io.ReadCloser, Info, error)
	// Names lists the names in the directory, at most max of them, sorted (which ones, when
	// there are more, is not defined). more counts the names beyond them that could be an
	// extension (a directory, a link, a file ending in .php; not beginning with a dot), by the
	// type the directory gives, without opening or listing them, up to MaxCountedNames.
	Names(max int) (names []string, more int, err error)
	// Path is the path the directory was opened at, for messages and records.
	Path() string
	Close() error
}

// DirOpener opens a directory below root one element at a time, each with
// O_NOFOLLOW|O_DIRECTORY: a link anywhere below root fails instead of being
// followed. root itself is trusted (the system root).
type DirOpener interface {
	OpenDirNoFollow(root, rel string) (Dir, error)
}

const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

// openChild never asks the kernel to resolve a second component or a link.
func openChild(parent *os.File, name string, directory bool) (*os.File, error) {
	if !validName(name) {
		return nil, ErrDenied
	}
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	if directory {
		flags |= syscall.O_DIRECTORY
	}
	fd, err := syscall.Openat(int(parent.Fd()), name, flags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (OS) OpenDirNoFollow(root, rel string) (Dir, error) {
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	path := root
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			syscall.Close(fd)
			return nil, fmt.Errorf("%w: no way up", ErrDenied)
		}
		next, err := syscall.Openat(fd, part, dirFlags, 0)
		syscall.Close(fd)
		if err != nil {
			return nil, err
		}
		fd, path = next, filepath.Join(path, part)
	}
	return &osDir{file: os.NewFile(uintptr(fd), path)}, nil
}

type osDir struct{ file *os.File }

func (d *osDir) Path() string { return d.file.Name() }

func (d *osDir) Info() (Info, error) {
	info, err := d.file.Stat()
	if err != nil {
		return Info{}, err
	}
	return infoOf(info), nil
}

// openAt opens a name of the directory: one element, no link, never blocking.
func (d *osDir) openAt(name string) (*os.File, Info, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return nil, Info{}, fmt.Errorf("%w: not a name in the directory", ErrDenied)
	}
	fd, err := syscall.Openat(int(d.file.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, Info{}, err
	}
	file := os.NewFile(uintptr(fd), filepath.Join(d.file.Name(), name))
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, Info{}, err
	}
	return file, infoOf(info), nil
}

// StatAt opens the name to look at it (fstat on what was opened, never a link).
func (d *osDir) StatAt(name string) (Info, error) {
	file, info, err := d.openAt(name)
	if err != nil {
		return Info{}, err
	}
	file.Close()
	return info, nil
}

func (d *osDir) OpenAt(name string) (io.ReadCloser, Info, error) {
	file, info, err := d.openAt(name)
	if err != nil {
		return nil, Info{}, err
	}
	if !info.Mode.IsRegular() {
		file.Close()
		return nil, Info{}, ErrNotRegular
	}
	return file, info, nil
}

// MaxCountedNames bounds how many names beyond a listing are counted.
const MaxCountedNames = 1_000_000

func (d *osDir) Names(max int) ([]string, int, error) {
	entries, err := d.file.ReadDir(max + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, err
	}
	names := make([]string, 0, len(entries))
	more := 0
	for {
		for _, entry := range entries {
			// A configuration file must neither displace a plugin header
			// nor count as an extension beyond the limit.
			if cmsConfigurationAt(d.Path(), entry.Name()) {
				continue
			}
			if len(names) < max {
				names = append(names, entry.Name())
			} else if countable(entry) {
				more++
			}
		}
		if errors.Is(err, io.EOF) || len(entries) == 0 || more >= MaxCountedNames {
			break
		}
		entries, err = d.file.ReadDir(4096)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, 0, err
		}
	}
	if more > MaxCountedNames {
		more = MaxCountedNames
	}
	sort.Strings(names)
	return names, more, nil
}

// countable: a name beyond the listing that could be an extension.
func countable(entry fs.DirEntry) bool {
	name, kind := entry.Name(), entry.Type()
	return !strings.HasPrefix(name, ".") && (kind.IsDir() || kind&fs.ModeSymlink != 0 || (kind.IsRegular() && strings.HasSuffix(name, ".php")))
}

func (d *osDir) Close() error { return d.file.Close() }

// OpenDirNoFollow on the discovery: any directory may be opened (nothing is
// listed by it); in it, only files with the name of a lockfile, recorded like
// every other file the discovery opens.
func (d *Discovery) OpenDirNoFollow(root, rel string) (Dir, error) {
	opener, ok := d.inner.(DirOpener)
	if !ok {
		return nil, fmt.Errorf("%w: directories cannot be opened", ErrDenied)
	}
	dir, err := opener.OpenDirNoFollow(root, rel)
	if err != nil {
		return nil, err
	}
	return &discoveryDir{Dir: dir, owner: d}, nil
}

type discoveryDir struct {
	Dir
	owner *Discovery
}

func (d *discoveryDir) checked(name string) error {
	if DeniedName(name, true) || !isLockfileName(name) {
		return fmt.Errorf("%w: not a file the discovery reads", ErrDenied)
	}
	return nil
}

func (d *discoveryDir) StatAt(name string) (Info, error) {
	// Additional manifests are only identified here. Their contents belong
	// to the corresponding family reader, via its own checked view.
	if DeniedName(name, true) || !validName(name) || !IsLockfileName(name) {
		return Info{}, ErrDenied
	}
	return d.Dir.StatAt(name)
}

func (d *discoveryDir) OpenAt(name string) (io.ReadCloser, Info, error) {
	if err := d.checked(name); err != nil {
		return nil, Info{}, err
	}
	d.owner.mu.Lock()
	d.owner.opened = append(d.owner.opened, filepath.Join(d.Path(), name))
	d.owner.mu.Unlock()
	return d.Dir.OpenAt(name)
}

// Names: the directory of a found application is not listed through this handle.
func (d *discoveryDir) Names(int) ([]string, int, error) {
	return nil, 0, fmt.Errorf("%w: not a directory the discovery lists", ErrDenied)
}

// OpenCMSDir opens a directory of a CMS (WordPress, Shopware) along its real path below root,
// without following a link. In it the discovery may list the names and open only the files that
// carry the header or version of a core or an extension: PHP files (never wp-config*.php),
// style.css, composer.json and manifest.xml; names that are never opened stay refused. Every
// opened file and listed directory is recorded.
func (d *Discovery) OpenCMSDir(root, rel string) (Dir, error) {
	opener, ok := d.inner.(DirOpener)
	if !ok {
		return nil, fmt.Errorf("%w: directories cannot be opened", ErrDenied)
	}
	dir, err := opener.OpenDirNoFollow(root, rel)
	if err != nil {
		return nil, err
	}
	return &cmsDir{Dir: dir, owner: d}, nil
}

// IsCMSFileName: a file of a CMS the discovery may open for its header or version.
func IsCMSFileName(name string) bool {
	lower := strings.ToLower(name)
	switch {
	case DeniedName(name, true), strings.HasPrefix(lower, "wp-config") && strings.HasSuffix(lower, ".php"):
		return false
	case strings.HasSuffix(name, ".php"), name == "style.css", name == "composer.json", name == "manifest.xml":
		return true
	}
	return false
}

type cmsDir struct {
	Dir
	owner *Discovery
}

func (d *cmsDir) StatAt(name string) (Info, error) {
	if !IsCMSFileName(name) || cmsConfiguration(filepath.Join(d.Path(), name)) {
		return Info{}, fmt.Errorf("%w: not a file the discovery reads", ErrDenied)
	}
	return d.Dir.StatAt(name)
}

func (d *cmsDir) OpenAt(name string) (io.ReadCloser, Info, error) {
	if !IsCMSFileName(name) || cmsConfiguration(filepath.Join(d.Path(), name)) {
		return nil, Info{}, fmt.Errorf("%w: not a file the discovery reads", ErrDenied)
	}
	d.owner.mu.Lock()
	d.owner.opened = append(d.owner.opened, filepath.Join(d.Path(), name))
	d.owner.mu.Unlock()
	return d.Dir.OpenAt(name)
}

func (d *cmsDir) Names(max int) ([]string, int, error) {
	d.owner.mu.Lock()
	d.owner.listed = append(d.owner.listed, d.Path())
	d.owner.mu.Unlock()
	names, more, err := d.Dir.Names(max)
	visible := names[:0]
	for _, name := range names {
		if !cmsConfiguration(filepath.Join(d.Path(), name)) {
			visible = append(visible, name)
		}
	}
	return visible, more, err
}
