package fsaccess

import (
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Livepatch is the entire host-only vocabulary of this sysfs exception.
type Livepatch struct {
	Name    string
	Enabled bool
}

const patchRoot = "/sys/kernel/livepatch"

var patchID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// ReadLivepatch never accepts a path or a container root. Verify the actual
// descriptor's mount, including the filesystem-relative location of binds.
func ReadLivepatch() (patches []Livepatch, err error) {
	before, err := liveTable(0)
	if err != nil {
		return nil, ErrUnreadable
	}
	tab, err := parseTable(before)
	if err != nil {
		return nil, ErrUnreadable
	}
	dir, err := (OS{}).OpenDirNoFollow("/", ".")
	if err != nil {
		return nil, ErrUnreadable
	}
	defer func() {
		if dir.Close() != nil {
			patches, err = nil, ErrUnreadable
		}
	}()
	patches, err = readPatches(dir.(*osDir).file, patchTree{tab: tab, mount: descriptorMount})
	after, checkErr := liveTable(0)
	if checkErr != nil || !slices.Equal(before, after) {
		return nil, ErrMountChanged
	}
	return patches, err
}

type patchTree struct {
	tab   table
	mount func(*os.File) (uint64, error)
}

// Only the three fixed directories, one checked child and enabled are
// reachable. Check the mount before touching the name and again on the fd.
func (tree patchTree) child(parent *os.File, name, location string, directory bool) (*os.File, error) {
	m := tree.tab.at(location)
	expected := strings.TrimPrefix(location, "/sys")
	if expected == "" {
		expected = "/"
	}
	if m.ID == 0 || m.Type != "sysfs" || m.location(location) != expected {
		return nil, ErrMountSkipped
	}
	f, err := openChild(parent, name, directory)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && location == patchRoot {
			return nil, os.ErrNotExist
		}
		return nil, ErrUnreadable
	}
	id, err := tree.mount(f)
	info, statErr := f.Stat()
	if err != nil || id != m.ID || statErr != nil || infoOf(info).Dev != m.Device ||
		directory != info.IsDir() || !directory && (!info.Mode().IsRegular() || infoOf(info).Nlink != 1) {
		f.Close()
		return nil, ErrUnreadable
	}
	return f, nil
}

func readPatches(parent *os.File, tree patchTree) (patches []Livepatch, err error) {
	location := ""
	for _, part := range []string{"sys", "kernel", "livepatch"} {
		location += "/" + part
		child, openErr := tree.child(parent, part, location, true)
		if errors.Is(openErr, os.ErrNotExist) {
			return []Livepatch{}, nil
		}
		if openErr != nil {
			return nil, openErr
		}
		defer func() {
			if child.Close() != nil {
				patches, err = nil, ErrUnreadable
			}
		}()
		parent = child
	}
	// In sysfs this directory contains one subdirectory per patch.
	info, err := parent.Stat()
	if err != nil {
		return nil, ErrUnreadable
	}
	if infoOf(info).Nlink > 66 {
		return nil, ErrTooLarge
	}
	names, err := parent.Readdirnames(64)
	if err != nil && err != io.EOF {
		return nil, ErrUnreadable
	}
	// Some mounts do not advertise a useful directory link count. A
	// shorter batch already proves EOF. At the boundary, require a
	// positive count rather than reading a 65th name.
	if len(names) == 64 && infoOf(info).Nlink != 66 {
		return nil, ErrTooLarge
	}
	slices.Sort(names)
	patches = make([]Livepatch, 0, len(names))
	for i, name := range names {
		if !patchID.MatchString(name) || DeniedName(name, true) || i > 0 && names[i-1] == name {
			return nil, ErrDenied
		}
		active, err := tree.enabled(parent, name)
		if err != nil {
			return nil, err
		}
		patches = append(patches, Livepatch{Name: name, Enabled: active})
	}
	return patches, nil
}

func (tree patchTree) enabled(parent *os.File, name string) (bool, error) {
	location := patchRoot + "/" + name
	dir, err := tree.child(parent, name, location, true)
	if err != nil {
		return false, ErrUnreadable
	}
	file, err := tree.child(dir, "enabled", location+"/enabled", false)
	if err != nil {
		dir.Close()
		return false, ErrUnreadable
	}
	var b [3]byte
	n, readErr := io.ReadFull(file, b[:])
	fileErr, dirErr := file.Close(), dir.Close()
	if fileErr != nil || dirErr != nil || readErr != io.ErrUnexpectedEOF ||
		n == 2 && b[1] != '\n' || b[0] != '0' && b[0] != '1' {
		return false, ErrUnreadable
	}
	return b[0] == '1', nil
}
