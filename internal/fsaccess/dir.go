package fsaccess

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	if err := d.checked(name); err != nil {
		return Info{}, err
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
