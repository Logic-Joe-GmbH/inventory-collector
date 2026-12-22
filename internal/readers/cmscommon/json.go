package cmscommon

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Object rejects ambiguous keys (including escaped duplicates), trailing input
// and excessive structure before allocating the next container.
func (s *Scan) Object(data []byte) map[string]any {
	return s.object(data, nil)
}

// A lock has a larger byte budget, but only one package and bounded
// top-level metadata are materialized at once.
func (s *Scan) object(data []byte, visit func(map[string]any) bool) map[string]any {
	if !utf8.Valid(data) {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	left, total, remaining := 12000, 500000, 10000
	// Only the sequence of packages may exceed a document. Charge all
	// other bytes (including padding) to a single metadata document.
	metadata := int64(len(data))
	var value func(int) (any, bool)
	value = func(depth int) (any, bool) {
		if depth > 32 || left == 0 || total == 0 || !s.input.Budget.Active() {
			s.Skip(1)
			return nil, false
		}
		left--
		total--
		tok, err := d.Token()
		if err != nil {
			return nil, false
		}
		switch tok {
		case json.Delim('{'):
			object := make(map[string]any)
			for d.More() {
				k, err := d.Token()
				key, ok := k.(string)
				if _, exists := object[key]; exists || !ok || err != nil {
					return nil, false
				}
				if depth == 1 && visit != nil && (key == "packages" || key == "packages-dev") {
					start, err := d.Token()
					if err != nil || start != json.Delim('[') {
						return nil, false
					}
					for d.More() {
						if remaining == 0 {
							s.Skip(1)
							return nil, false
						}
						remaining--
						outer := left
						left = 12000
						before := d.InputOffset()
						entry, valid := value(depth + 2)
						size := d.InputOffset() - before
						if size > Document {
							s.Skip(1)
							return nil, false
						}
						metadata -= size
						left = outer
						p, _ := entry.(map[string]any)
						if !valid || p == nil || !visit(p) {
							return nil, false
						}
					}
					end, err := d.Token()
					if err != nil || end != json.Delim(']') {
						return nil, false
					}
					object[key] = true
					continue
				}
				v, ok := value(depth + 1)
				if !ok {
					return nil, false
				}
				object[key] = v
			}
			end, err := d.Token()
			return object, err == nil && end == json.Delim('}')
		case json.Delim('['):
			var array []any
			for d.More() {
				v, ok := value(depth + 1)
				if !ok {
					return nil, false
				}
				array = append(array, v)
			}
			end, err := d.Token()
			return array, err == nil && end == json.Delim(']')
		}
		return tok, true
	}
	root, ok := value(1)
	if _, err := d.Token(); !ok || err != io.EOF {
		return nil
	}
	if metadata > Document {
		s.Skip(1)
		return nil
	}
	object, _ := root.(map[string]any)
	return object
}

var coordinate = regexp.MustCompile(`^[a-z0-9]([a-z0-9_.-]*[a-z0-9])?/[a-z0-9]([a-z0-9_.-]*[a-z0-9])?$`)

func Coordinate(name string) bool { return len(name) <= 201 && coordinate.MatchString(name) }

type Package struct {
	Name, Version, Kind, Installer string
	Extra                          map[string]any
}

// Lock only indexes Composer evidence locally. The existing lockfile reader
// owns those packages. A broken or cut lock cannot prove non-ownership.
func (s *Scan) Lock(index func(Package)) bool {
	if !s.input.CMSComposer {
		s.lockDenied = true
		return false
	}
	valid := false
	found := s.Read("composer.lock", 8<<20, false, func(data []byte) bool {
		seen := make(map[string]bool)
		obj := s.object(data, func(p map[string]any) bool {
			name, _ := p["name"].(string)
			version, _ := p["version"].(string)
			if len(name) > 201 || version == "" || len(version) > 255 {
				return false
			}
			name = strings.ToLower(name)
			if !Coordinate(name) || seen[name] {
				return false
			}
			seen[name] = true
			kind, _ := p["type"].(string)
			extra, _ := p["extra"].(map[string]any)
			installer, _ := extra["installer-name"].(string)
			if len(installer) > 100 {
				return false
			}
			if len(version) > 1 && (version[0] == 'v' || version[0] == 'V') {
				version = version[1:]
			}
			index(Package{name, version, kind, installer, extra})
			return true
		})
		valid = obj["packages"] == true
		return valid
	})
	return !found && s.status == "read" || found && valid
}
