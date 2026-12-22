// Package cmscommon handles shared limits and evidence for CMS cores and extensions.
// All paths here are relative to the application, never evidence for export.
package cmscommon

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	Head     = 8 << 10
	Document = 256 << 10
)

type Scan struct {
	input      contract.Input
	system     string
	core       bool
	version    string
	status     string
	skipped    int
	listed     bool
	lockDenied bool
	seen       map[string]bool
	extensions []contract.Component
}

func Run(in contract.Input, system string, collect func(*Scan)) contract.Result {
	// Retained evidence, indexes and scratch between calls to WithFile.
	const retained = 4 << 20
	if !in.Budget.Reserve(retained) {
		return contract.Result{Status: "truncated", Skipped: 1}
	}
	defer in.Budget.Release(retained)
	s := &Scan{input: in, system: system, status: "read", seen: make(map[string]bool)}
	collect(s)
	if !in.Budget.Active() {
		return contract.Result{Status: "truncated", Skipped: max(1, s.skipped)}
	}
	if s.status == "unreadable" {
		return contract.Result{Status: "unreadable"}
	}
	if s.lockDenied {
		// Without ownership evidence keep an independently identified core,
		// but never infer an empty extension list or a missing installation.
		if !s.core && s.status == "read" {
			return contract.Result{Status: "not_collected"}
		}
		s.Gap()
	}
	if !s.core && !s.listed && s.status == "read" {
		return contract.Result{Status: "absent"}
	}
	if !s.core {
		s.Gap()
	}
	result := contract.Result{Status: s.status, Skipped: s.skipped, Components: s.extensions}
	if s.core {
		result.Components = []contract.Component{{
			Type: "application", BOMRef: s.ref(), Name: system, Version: s.version,
			Properties: []contract.Property{
				{Name: "secmon:cms", Value: system},
				{Name: "secmon:cms-role", Value: "core"},
			},
			Components: s.extensions,
		}}
	}
	return result
}

func (s *Scan) ref() string {
	return "app:" + s.input.ApplicationKey + "/cms/" + s.system
}

func (s *Scan) Gap() {
	if s.status == "read" {
		s.status = "partial"
	}
}

func (s *Scan) Skip(n int) {
	if s.status != "unreadable" {
		s.status = "truncated"
		s.skipped += n
	}
}

func (s *Scan) failed(err error, listed bool) {
	switch {
	case errors.Is(err, contract.ErrMasked):
		return
	case errors.Is(err, contract.ErrNotExist):
		if listed {
			s.Gap()
		}
	case errors.Is(err, contract.ErrBudget), errors.Is(err, contract.ErrTooLarge):
		s.Skip(1)
	case listed && errors.Is(err, contract.ErrUnreadable):
		// The view distinguishes a listed hard link from an I/O failure
		// (the latter invalidates the entire result in the registry).
		s.Gap()
		s.skipped++
	default:
		s.status = "unreadable"
	}
}

// Each walks only the fixed levels chosen by the caller. A vanished subdirectory
// is a gap, whereas a missing optional top-level place is normal.
func (s *Scan) Each(dir string, nested bool, limit int, visit func(string)) bool {
	if !s.input.Budget.Active() || s.status == "unreadable" {
		return false
	}
	names, err := s.input.Files.ReadDir(s.input.Application + "/" + dir)
	if err != nil {
		s.failed(err, nested)
		return false
	}
	s.listed = true
	if len(names) > limit {
		s.Skip(len(names) - limit)
		names = names[:limit]
	}
	for _, name := range names {
		if !s.input.Budget.Active() || s.status == "unreadable" {
			return false
		}
		if name == "cmdline" || name == "environ" {
			continue
		}
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") || len(name) > 255 {
			s.Skip(1)
			continue
		}
		visit(name)
	}
	return true
}

// Read parses into caller-local variables. Commit them only on true, after Close.
// Heads may belong to large PHP files. Never accept a cut final line as a literal.
func (s *Scan) Read(file string, limit int64, listed bool, parse func([]byte) bool) bool {
	found, _ := s.Probe(file, limit, listed, parse)
	return found
}

// Probe distinguishes an intentional mask from a missing alternative.
func (s *Scan) Probe(file string, limit int64, listed bool, parse func([]byte) bool) (found, masked bool) {
	if !s.input.Budget.Active() || s.status == "unreadable" {
		return false, false
	}
	limits := contract.Limits{Read: limit, Memory: 32 * limit}
	if file == "composer.lock" {
		limits.Memory = 64 << 20
	}
	full := s.input.Application + "/" + file
	err := s.input.Files.WithFile(full, limits, func(f contract.File) error {
		// The guarded view has already checked every final link and the
		// resolved target against this slot's policy (including listed paths).
		size := f.Info().Size
		if size < 0 || (size > limit && limit != Head) {
			s.Skip(1)
			return nil
		}
		var data []byte
		var err error
		if size > limit {
			data = make([]byte, limit)
			if _, err = io.ReadFull(f, data); err == nil {
				data = data[:bytes.LastIndexByte(data, '\n')+1]
			}
		} else {
			data, err = contract.ReadAll(f, limit)
		}
		if err != nil {
			return err
		}
		if !parse(data) {
			if size > limit {
				s.Skip(1)
			} else {
				s.Gap()
			}
		}
		return nil
	})
	if err != nil {
		if s.system == "typo3" && !listed && file == "typo3/sysext/core/ext_emconf.php" && err == contract.ErrDenied {
			// Keep independently readable extensions. The registry supplies
			// the reason only for a denial from the guarded Open itself.
			s.Gap()
			s.skipped++
			return false, false
		}
		s.failed(err, listed)
		return false, errors.Is(err, contract.ErrMasked)
	}
	return true, false
}

// Send only a bounded technical key and a release, never free text.
// Exclude address-like keys and incomplete or arbitrary version suffixes.
var keyForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)
var release = regexp.MustCompile(`^[0-9]{1,5}(\.[0-9]{1,8}){1,2}([.+~_-]?(alpha|beta|rc|RC|M|GA|ga|Final|final|RELEASE|release|SP|sp|p|patch|build|b|a|pre|dev|LTS|lts)[0-9]{0,4}|[+~_-][0-9]{1,4})?$`)

func Key(name string) bool { return keyForm.MatchString(name) }

func Version(raw string) string {
	if len(raw) > 40 || !release.MatchString(raw) {
		return ""
	}
	return raw
}

func (s *Scan) Core(version string) {
	s.core = true
	s.version = Version(version)
	if s.version == "" {
		s.Gap()
	}
}

func (s *Scan) HasCore() bool { return s.core }

var drupalRelease = regexp.MustCompile(`^8\.x-[0-9]{1,5}\.[0-9]{1,8}(-(alpha|beta|rc)[0-9]{1,4})?$`)

func ExtensionVersion(system, raw string) string {
	if system == "drupal" && drupalRelease.MatchString(raw) {
		return raw
	}
	return Version(raw)
}

// The platform, not the collector, calls cmsExtensionIdentity on these facts.
func (s *Scan) Extension(place, key, version string) {
	kind := "plugin"
	if place == "themes" {
		kind = "theme"
	}
	id := kind + "/" + strings.ToLower(key)
	if !Key(key) || s.seen[id] || len(s.extensions) >= 1300 {
		s.Skip(1)
		return
	}
	s.seen[id] = true
	if s.system != "firstspirit" && s.input.Names.NoNames() {
		local, err := s.input.Names.Local(identity.Service, s.input.Slot, s.system+":"+id, identity.Sensitive)
		if err != nil {
			s.Gap()
			return
		}
		key = string(local.Key)
	}
	version = ExtensionVersion(s.system, version)
	if version == "" {
		s.Gap()
	}
	s.extensions = append(s.extensions, contract.Component{
		Type: "library", BOMRef: s.ref() + "/" + place + "/" + key,
		Name: key, Version: version,
		Properties: []contract.Property{
			{Name: "secmon:cms", Value: s.system},
			{Name: "secmon:extension-kind", Value: kind},
			{Name: "secmon:extension-key", Value: key},
			{Name: "secmon:extension-place", Value: place},
			{Name: "secmon:extension-header", Value: "true"},
		},
	})
}
