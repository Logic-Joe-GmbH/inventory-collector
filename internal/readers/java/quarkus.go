package java

import (
	"path"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type archiveRole uint8

const (
	ordinary archiveRole = iota
	launcher
	payload
	dependency
)

type fastJar struct{ classPath string }

// The view checks path permissions. A permitted target must also keep
// its role: in particular an app JAR must never be treated as a library.
func (role archiveRole) accepts(app, resolved string) bool {
	if path.Ext(resolved) != ".jar" {
		return false
	}
	dir := path.Dir(resolved)
	switch role {
	case launcher:
		return dir == app
	case payload:
		return dir == path.Join(app, "app")
	case dependency:
		return dir == path.Join(app, "lib/boot") || dir == path.Join(app, "lib/main")
	}
	return false
}

// The launcher is evidence of the layout, never a source of paths to open.
// Only inspect one level of each fixed directory in the same application.
func (s *scan) quarkus(dir string, layout *fastJar) {
	for _, home := range append([]string{"/home", "/var/home", "/root"}, s.in.Homes...) {
		if dir == home || strings.HasPrefix(dir, home+"/") {
			s.gap(contract.ErrDenied)
			return
		}
	}
	for _, sub := range []string{"lib/boot", "lib/main", "app"} {
		if !s.in.Budget.Active() {
			s.gap(limit)
			return
		}
		base := path.Join(dir, sub)
		names, err := s.in.Files.ReadDir(base)
		if err != nil {
			s.gap(err)
			continue
		}
		if sub == "lib/boot" {
			s.checkBoot(names, layout.classPath)
		}
		role := dependency
		if sub == "app" {
			role = payload
		}
		found := false
		for _, name := range names {
			if !s.in.Budget.Active() {
				s.gap(limit)
				return
			}
			if path.Ext(name) != ".jar" {
				continue
			}
			if path.Base(name) != name {
				s.gap(contract.ErrDenied)
				continue
			}
			found = true
			s.file(path.Join(base, name), role)
		}
		if !found {
			s.gap(contract.ErrNotExist)
		}
	}
}

// A missing declared boot dependency is a gap even if siblings remain.
// Compare against the listing only. Never resolve a manifest token as a path.
func (s *scan) checkBoot(names []string, classPath string) {
	slices.Sort(names)
	for item := range strings.FieldsSeq(classPath) {
		if !s.in.Budget.Active() {
			s.gap(limit)
			return
		}
		name, ok := strings.CutPrefix(item, "lib/boot/")
		if !ok || path.Base(name) != name || path.Ext(name) != ".jar" {
			s.gap(contract.ErrDenied)
			continue
		}
		if _, ok := slices.BinarySearch(names, name); !ok {
			s.gap(contract.ErrNotExist)
		}
	}
}
