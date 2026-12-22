// Package setup implements local, root-only installation steps. No commands
// are started here. No content from the host is returned to the caller.
package setup

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const output = "inventory-collector-discovery"

type directory struct {
	root  *os.Root
	fd    *os.File
	mount string
}

func (d directory) close() {
	d.root.Close()
	d.fd.Close()
}

func stat(f *os.File) (syscall.Stat_t, error) {
	info, err := f.Stat()
	if err != nil {
		return syscall.Stat_t{}, invalid
	}
	return *info.Sys().(*syscall.Stat_t), nil
}

func mountID(f *os.File) string {
	r, err := os.OpenRoot("/proc/self/fdinfo")
	if err != nil {
		return ""
	}
	defer r.Close()
	b, err := r.ReadFile(strconv.Itoa(int(f.Fd())))
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if id, ok := strings.CutPrefix(line, "mnt_id:\t"); ok {
				return id
			}
		}
	}
	return ""
}

// Only the kernel's own descriptor reference is followed. The inspected
// directory stays pinned for the entire operation, including its fsync.
func descend(r *os.Root, name, mount string, owner uint32) (directory, error) {
	f, err := r.OpenFile(name, syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return directory{}, err
	}
	s, err := stat(f)
	id := mountID(f)
	if err != nil || s.Uid != owner || s.Mode&0022 != 0 || id == "" || mount != "" && mount != id {
		f.Close()
		return directory{}, invalid
	}
	next, err := os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		f.Close()
		return directory{}, invalid
	}
	return directory{next, f, id}, nil
}

func anchor(parts ...string) (directory, error) {
	base, err := os.OpenRoot("/")
	if err != nil {
		return directory{}, invalid
	}
	defer base.Close()
	var d directory
	for _, name := range parts {
		next, err := descend(base, name, "", 0)
		if d.root != nil {
			d.close()
		}
		if err != nil {
			return directory{}, err
		}
		d, base = next, next.root
	}
	return d, nil
}

func (d directory) file(name string, owner uint32, limit int64) (*os.File, syscall.Stat_t, error) {
	info, err := d.root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return nil, syscall.Stat_t{}, invalid
	}
	f, err := d.root.OpenFile(name, syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, syscall.Stat_t{}, invalid
	}
	s, err := stat(f)
	if err != nil || s.Ino != info.Sys().(*syscall.Stat_t).Ino || s.Mode&0170000 != 0100000 || s.Uid != owner || s.Nlink != 1 || s.Mode&07022 != 0 || s.Size > limit || d.mount != mountID(f) {
		f.Close()
		return nil, syscall.Stat_t{}, invalid
	}
	return f, s, nil
}

func (d directory) read(name string, limit int64) ([]byte, syscall.Stat_t, error) {
	f, s, err := d.file(name, 0, limit)
	if err != nil {
		return nil, s, invalid
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if f.Close() != nil || err != nil || int64(len(b)) != s.Size {
		return nil, s, invalid
	}
	return b, s, nil
}

func (d directory) save(name string, b []byte, mode, group uint32, replace bool) error {
	tmp := name
	if replace {
		tmp = fmt.Sprintf(".setup-%x", randBytes(12))
	}
	f, err := d.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return invalid
	}
	_, err = f.Write(b)
	ok := err == nil && f.Chown(0, int(group)) == nil && f.Chmod(fs.FileMode(mode&0777)) == nil && f.Sync() == nil
	if f.Close() != nil || !ok || replace && d.root.Rename(tmp, name) != nil {
		d.root.Remove(tmp)
		return invalid
	}
	return d.fd.Sync()
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

var generation = regexp.MustCompile("^gen-[0-9a-f]{16}$")
var application = regexp.MustCompile("^[0-9a-f]{16}$")

func (d directory) names() ([]string, error) {
	f, err := d.root.Open(".")
	if err != nil {
		return nil, invalid
	}
	names, err := f.Readdirnames(8193)
	if f.Close() != nil || err != nil && err != io.EOF || len(names) > 8192 {
		return nil, invalid
	}
	return names, nil
}

func (d directory) entry(name string, owner uint32, remove bool) error {
	f, _, err := d.file(name, owner, 128<<20)
	if err != nil || f.Close() != nil || remove && d.root.Remove(name) != nil {
		return invalid
	}
	return nil
}

// Fixed depth. Validate the entire tree before the deletion pass. Never
// resolve either pointer, even for an interrupted old generation.
func (d directory) generations(owner uint32, remove bool) error {
	names, err := d.names()
	if err != nil {
		return invalid
	}
	for _, name := range names {
		switch {
		case name == "salt":
			continue
		case name == "current" || name == "current.new":
			link, err := d.root.Lstat(name)
			target, e := d.root.Readlink(name)
			if err != nil || e != nil || !generation.MatchString(target) || link.Sys().(*syscall.Stat_t).Uid != owner || remove && d.root.Remove(name) != nil {
				return invalid
			}
		case generation.MatchString(name):
			gen, err := descend(d.root, name, d.mount, owner)
			if err != nil {
				return invalid
			}
			err = gen.contents(owner, remove)
			gen.close()
			if err != nil || remove && d.root.Remove(name) != nil {
				return invalid
			}
		case owner != 0 && slices.Contains([]string{"attempt", "complete", "retry", "consumed"}, strings.TrimSuffix(name, ".new")):
			if d.entry(name, owner, remove) != nil {
				return invalid
			}
		default:
			return invalid
		}
	}
	return nil
}

func (d directory) contents(owner uint32, remove bool) error {
	names, err := d.names()
	if err != nil {
		return invalid
	}
	for _, name := range names {
		if owner == 0 && application.MatchString(name) {
			app, err := descend(d.root, name, d.mount, owner)
			if err != nil {
				return invalid
			}
			locks, err := app.names()
			for _, lock := range locks {
				if !slices.Contains([]string{"composer.lock", "package-lock.json", "pnpm-lock.yaml"}, lock) || app.entry(lock, owner, remove) != nil {
					err = invalid
					break
				}
			}
			app.close()
			if err != nil || remove && d.root.Remove(name) != nil {
				return invalid
			}
			continue
		}
		if name != "applications.json" && name != "summary.txt" && !(owner != 0 && (name == "inventory.json" || name == "observations.json")) || d.entry(name, owner, remove) != nil {
			return invalid
		}
	}
	return nil
}

// The digest is stored privately across interruptions, never emitted. A
// missing salt is allowed only with an empty, proven first-install directory.
func migrate(admin directory, op string, uid, gid uint32) error {
	if _, _, err := admin.read("discovery-migration.pending", 128); err != nil {
		return invalid
	}
	record, err := descend(admin.root, ".installation", admin.mount, 0)
	if err != nil {
		return invalid
	}
	defer record.close()
	parent, err := anchor("var", "lib")
	if err != nil {
		return invalid
	}
	defer parent.close()
	info, err := parent.root.Lstat(output)
	if err != nil {
		if op == "remove" && errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return invalid
	}
	owner := info.Sys().(*syscall.Stat_t).Uid
	if owner != 0 && owner != uid {
		return invalid
	}
	d, err := descend(parent.root, output, parent.mount, owner)
	if err != nil {
		return invalid
	}
	defer d.close()
	initial, err := stat(d.fd)
	if err != nil || initial.Ino != info.Sys().(*syscall.Stat_t).Ino || owner != 0 && (initial.Gid != gid || initial.Mode&07777 != 0750) {
		return invalid
	}
	if d.generations(owner, false) != nil {
		return invalid
	}
	salt, err := d.root.Lstat("salt")
	if errors.Is(err, fs.ErrNotExist) && owner == 0 && op == "prepare" {
		entries, readErr := d.names()
		_, _, fresh := record.read("fresh", 32)
		_, proof := record.root.Lstat("salt.digest")
		if readErr != nil || len(entries) != 0 || fresh != nil || !errors.Is(proof, fs.ErrNotExist) || d.save("salt", randBytes(32), 0600, 0, false) != nil {
			return invalid
		}
		salt, err = d.root.Lstat("salt")
	}
	if err != nil {
		return invalid
	}
	old := salt.Sys().(*syscall.Stat_t).Uid
	if old != uid && old != 0 || owner == uid && old != uid {
		return invalid
	}
	f, s, err := d.file("salt", old, 32)
	if err != nil {
		return invalid
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil || len(b) != 32 || bytes.Equal(b, make([]byte, 32)) || s.Mode&0777 != 0600 || old == uid && s.Gid != gid {
		return invalid
	}
	digest := sha256.Sum256(b)
	if _, err := record.root.Lstat("salt.digest"); errors.Is(err, fs.ErrNotExist) && op == "prepare" && old == 0 {
		if record.save("salt.digest", digest[:], 0600, 0, false) != nil {
			return invalid
		}
	}
	expected, _, err := record.read("salt.digest", 32)
	if err != nil || !bytes.Equal(expected, digest[:]) {
		return invalid
	}
	switch op {
	case "prepare":
		if owner == 0 {
			if d.generations(owner, true) != nil || d.fd.Sync() != nil {
				return invalid
			}
		}
	case "salt":
		if old == 0 && (f.Chown(int(uid), int(gid)) != nil || f.Sync() != nil) {
			return invalid
		}
	case "directory":
		if old != uid || owner == 0 && (d.fd.Chmod(0750) != nil || d.fd.Chown(int(uid), int(gid)) != nil || d.fd.Sync() != nil) {
			return invalid
		}
	case "verify":
		if owner != uid || old != uid {
			return invalid
		}
	case "remove":
		if d.generations(owner, true) != nil || d.root.Remove("salt") != nil || parent.root.Remove(output) != nil || parent.fd.Sync() != nil {
			return invalid
		}
	default:
		return invalid
	}
	return nil
}

// Run accepts only fixed operations. The two numbers are the confirmed UID
// and primary GID. The only possible output is the effective container switch.
func Run(args []string, out io.Writer) error {
	if os.Geteuid() != 0 || len(args) != 3 {
		return invalid
	}
	admin, err := anchor("etc", "inventory-collector")
	if err != nil {
		return invalid
	}
	defer admin.close()
	if args[0] == "selection" || args[0] == "config" {
		before, s, err := admin.read("config.json", 1<<20)
		if err != nil {
			return invalid
		}
		after, enabled, err := options(before, args[1], args[2])
		if err != nil {
			return invalid
		}
		if args[0] == "selection" {
			_, err = fmt.Fprintln(out, enabled)
			return err
		}
		if bytes.Equal(before, after) {
			return nil
		}
		return admin.save("config.json", after, s.Mode, s.Gid, true)
	}
	uid, e1 := strconv.ParseUint(args[1], 10, 32)
	gid, e2 := strconv.ParseUint(args[2], 10, 32)
	if e1 != nil || e2 != nil || uid == 0 || gid == 0 || uid >= 65534 || gid >= 65534 {
		return invalid
	}
	return migrate(admin, args[0], uint32(uid), uint32(gid))
}
