// Package mounts joins process groups to filesystem evidence. It never opens
// a path from mountinfo. fsaccess independently resolves and pins each source.
package mounts

import (
	"crypto/sha256"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

const maxTable = 4 << 20

type table struct {
	root     fsaccess.Mount
	points   map[string]fsaccess.Mount
	overlays map[fsaccess.Mount]bool
	tasks    map[string]fsaccess.Mount
	roots    map[coordinates]fsaccess.Mount
	hash     [32]byte
}

type coordinates struct {
	device     uint64
	root, kind string
}

func position(m fsaccess.Mount) coordinates { return coordinates{m.Device, m.Root, m.Type} }

func number(s string, bits int) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, bits)
	return n, err == nil && strconv.FormatUint(n, 10) == s
}

func clean(p string) bool {
	return len(p) <= 4095 && path.IsAbs(p) && path.Clean(p) == p &&
		utf8.ValidString(p) && strings.IndexFunc(p, unicode.IsControl) < 0
}

func parseTable(data []byte, host bool) (table, bool) {
	if len(data) == 0 || len(data) > maxTable || data[len(data)-1] != '\n' {
		return table{}, false
	}
	t := table{hash: sha256.Sum256(data), points: make(map[string]fsaccess.Mount),
		overlays: make(map[fsaccess.Mount]bool), tasks: make(map[string]fsaccess.Mount)}
	ids := make(map[uint64]bool)
	t.roots = make(map[coordinates]fsaccess.Mount)
	options := make(map[fsaccess.Mount]string)
	for line := range strings.SplitSeq(string(data[:len(data)-1]), "\n") {
		if len(line) > 65536 || len(ids) >= 16384 {
			return table{}, false
		}
		left, right, ok := strings.Cut(line, " - ")
		a, b := strings.SplitN(left, " ", 7), strings.SplitN(right, " ", 4)
		if !ok || len(a) < 6 || len(b) != 3 || a[5] == "" || b[0] == "" || b[1] == "" || b[2] == "" {
			return table{}, false
		}
		id, valid := number(a[0], 32)
		_, parent := number(a[1], 32)
		major, minor, _ := strings.Cut(a[2], ":")
		ma, x := number(major, 12)
		mi, y := number(minor, 20)
		root, point := fsaccess.MountPaths(a[3], a[4])
		if !valid || !parent || !x || !y || id == 0 || ids[id] ||
			a[3] == "" || a[4] == "" || !utf8.ValidString(b[0]) || strings.IndexFunc(b[0], unicode.IsControl) >= 0 {
			return table{}, false
		}
		ids[id] = true
		if point == "" {
			continue
		}
		if root == "" {
			t.points[point] = fsaccess.Mount{}
			continue
		}
		m := fsaccess.Mount{ID: id, Device: ma<<8 | mi&255 | (mi&^255)<<12, Root: root, Point: point, Type: b[0]}
		if _, exists := t.points[point]; exists {
			t.points[point] = fsaccess.Mount{}
			continue
		}
		t.points[point] = m
		if host && m.Type == "overlay" {
			options[m] = b[2]
		}
	}
	t.root = t.points["/"]
	if t.root.ID == 0 {
		return table{}, false
	}
	if host {
		for p, m := range t.points {
			if m.ID == 0 || t.at(p).ID == 0 {
				continue
			}
			if _, found := t.roots[position(m)]; found {
				t.roots[position(m)] = fsaccess.Mount{}
			} else {
				t.roots[position(m)] = m
			}
			if m.Type == "overlay" && t.localLayers(options[m]) {
				t.overlays[m] = true
			}
			if path.Base(p) == "rootfs" {
				dir := path.Dir(p)
				if path.Base(path.Dir(path.Dir(dir))) == "io.containerd.runtime.v2.task" {
					key := "/" + path.Base(path.Dir(dir)) + "/" + path.Base(dir)
					if _, seen := t.tasks[key]; seen {
						m = fsaccess.Mount{}
					}
					t.tasks[key] = m
				}
			}
		}
	}
	return t, true
}

func sameRoot(a, b fsaccess.Mount) bool {
	return a.ID != 0 && b.ID != 0 && a.Device == b.Device && a.Type == b.Type && a.Root == b.Root
}

func (t table) at(p string) fsaccess.Mount {
	var selected fsaccess.Mount
	for p != "/" {
		if m, ok := t.points[p]; ok {
			if m.ID == 0 {
				return m
			}
			if selected.ID == 0 {
				selected = m
			}
		}
		p = path.Dir(p)
	}
	if selected.ID != 0 {
		return selected
	}
	return t.root
}

// Only host table evidence, never driver conventions. Ambiguous escapes,
// relative layers, nested overlays and unknown backing stores fail closed.
func (t table) localLayers(opts string) bool {
	seen := map[string]bool{}
	for option := range strings.SplitSeq(opts, ",") {
		k, value, _ := strings.Cut(option, "=")
		switch k {
		case "lowerdir", "upperdir", "workdir":
		default:
			if strings.Contains(k, "dir") {
				return false
			}
			continue
		}
		if seen[k] || strings.Contains(value, "\\") || k != "lowerdir" && strings.Contains(value, ":") {
			return false
		}
		seen[k] = true
		for layer := range strings.SplitSeq(value, ":") {
			if !clean(layer) || layer == "/" {
				return false
			}
			switch t.at(layer).Type {
			case "ext4", "xfs", "btrfs", "zfs":
			default:
				return false
			}
		}
	}
	return seen["lowerdir"] && seen["upperdir"] == seen["workdir"]
}

func under(p string, bases ...string) bool {
	for _, base := range bases {
		if p == base || strings.HasPrefix(p, base+"/") {
			return true
		}
	}
	return false
}

func safeData(p string) bool {
	if !clean(p) || p == "/" {
		return false
	}
	for part := range strings.SplitSeq(p[1:], "/") {
		if fsaccess.DeniedDirectory(part) || fsaccess.DeniedName(part, true) || strings.HasPrefix(strings.ToLower(part), "config") {
			return false
		}
	}
	return true
}

// Called only after fsaccess has proved the exact longest matching mount,
// including the relative part, in the host and private namespaces.
func volume(logical, host string) bool {
	if !safeData(logical) || !safeData(host) ||
		!under(logical, "/var/www", "/app", "/usr/src/app", "/home/node/app", "/opt", "/srv", "/usr/local") {
		return false
	}
	for _, base := range []string{"/var/lib/docker/volumes/", "/var/lib/containers/storage/volumes/"} {
		if rest, ok := strings.CutPrefix(host, base); ok {
			_, data, found := strings.Cut(rest, "/")
			return found && under("/"+data, "/_data")
		}
	}
	return under(host, "/srv", "/var/www", "/opt", "/usr/local") && strings.Count(host, "/") > 1 &&
		host != "/var/www" && host != "/usr/local"
}
