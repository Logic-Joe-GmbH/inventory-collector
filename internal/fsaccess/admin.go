package fsaccess

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
)

// OpenAdminFile opens a file that only the administrator may be able to
// change, and proves it on the opened file itself, not on its path: the file
// that is read or executed afterwards is the one that was checked.
//
// The file must be regular, belong to adminUID and not be writable by group or
// others. Every directory above it, up to the root, must belong to the
// administrator or root and must not be writable by others either, so that
// nobody else can put another file in its place. A directory with the sticky
// bit (/tmp) is accepted where the entry below it belongs to the administrator:
// there only the owner can rename or remove an entry.
func OpenAdminFile(files FS, path string, adminUID uint32) (io.ReadCloser, error) {
	cleaned, err := clean(path)
	if err != nil {
		return nil, err
	}
	file, err := files.Open(cleaned)
	if err != nil {
		return nil, err
	}
	handle, ok := file.(interface{ Stat() (fs.FileInfo, error) })
	if !ok {
		file.Close()
		return nil, errors.New("the file cannot be checked after opening")
	}
	stat, err := handle.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	info := infoOf(stat)
	problem := ""
	switch {
	case !info.Mode.IsRegular():
		problem = "must be a regular file"
	case info.UID != adminUID:
		problem = fmt.Sprintf("must belong to the administrator (uid %d), belongs to uid %d", adminUID, info.UID)
	case info.Mode.Perm()&0o022 != 0:
		problem = fmt.Sprintf("must not be writable by group or others (mode %04o)", info.Mode.Perm())
	}
	if problem == "" {
		err = checkAncestors(files, cleaned, info.UID, adminUID)
	} else {
		err = fmt.Errorf("%s: %s", cleaned, problem)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func checkAncestors(files FS, path string, childUID, adminUID uint32) error {
	trusted := func(uid uint32) bool { return uid == 0 || uid == adminUID }
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := files.Stat(dir)
		if err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
		if !trusted(info.UID) {
			return fmt.Errorf("%s: must belong to the administrator, belongs to uid %d", dir, info.UID)
		}
		// A link has no permissions of its own; who may replace it is decided by
		// the directory it lies in, which is checked next.
		link := info.Mode&fs.ModeSymlink != 0
		if !link && info.Mode.Perm()&0o022 != 0 && !(info.Mode&fs.ModeSticky != 0 && trusted(childUID)) {
			return fmt.Errorf("%s: must not be writable by group or others (mode %04o)", dir, info.Mode.Perm())
		}
		if dir == "/" || dir == "." {
			return nil
		}
		childUID = info.UID
	}
}
