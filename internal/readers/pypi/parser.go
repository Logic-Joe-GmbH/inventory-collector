package pypi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	maxFile    = 16 << 20
	maxLine    = 64 << 10
	maxEntries = 100_000
	maxDepth   = 32
)

type Package struct {
	Name, Version string
	Unresolved    bool
}

type Batch struct {
	Status  string
	Skipped int
	Entries []Package
	scopes  map[int]string // declaration evidence, indexed like Entries
}

var (
	validName  = regexp.MustCompile("^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$")
	separators = regexp.MustCompile("[-_.]+")
	// The input spelling, including local version and epoch, is retained.
	release = regexp.MustCompile("(?i)^v?([0-9]+!)?[0-9]+([.][0-9]+)*([-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?(-[0-9]+|[-_.]?(post|rev|r)[-_.]?[0-9]*)?([-_.]?dev[-_.]?[0-9]*)?([+][a-z0-9]+([-_.][a-z0-9]+)*)?$")
)

func (b *Batch) mark(index int, scope string) {
	if scope == "" || index >= len(b.Entries) {
		return
	}
	if b.scopes == nil {
		b.scopes = map[int]string{}
	}
	b.scopes[index] = scope
}

func (b *Batch) gap() {
	if b.Status != "truncated" {
		b.Status = "partial"
	}
	b.Skipped++
}

func (b *Batch) limit() {
	b.Status = "truncated"
	b.Skipped++
}

func canonical(name string) string { return separators.ReplaceAllString(strings.ToLower(name), "-") }

func (b *Batch) add(m contract.Meter, name, version string, unresolved bool) {
	if len(b.Entries) >= maxEntries || !m.Active() {
		b.limit()
		return
	}
	if len(name) > 214 || len(version) > 128 || !validName.MatchString(name) || !release.MatchString(version) {
		b.gap()
		return
	}
	if !m.Reserve(128 + int64(len(name)+len(version))) {
		b.limit()
		return
	}
	name = canonical(name)
	b.Entries = append(b.Entries, Package{name, strings.Clone(version), unresolved})
}

// Parse accepts one open file. It never follows includes, indexes or URLs.
func Parse(file contract.File, m contract.Meter, name string) Batch {
	info := file.Info()
	if name == "METADATA" && info.Nlink > 1 {
		return Batch{Status: "partial", Skipped: 1}
	}
	if info.Nlink > 1 || info.Size < 0 {
		return Batch{Status: "unreadable", Skipped: 1}
	}
	if info.Size > maxFile || !m.Reserve(info.Size*2+4096) {
		return Batch{Status: "truncated", Skipped: 1}
	}
	defer m.Release(info.Size*2 + 4096)
	data, err := contract.ReadAll(file, maxFile)
	if errors.Is(err, contract.ErrBudget) || errors.Is(err, contract.ErrTooLarge) {
		return Batch{Status: "truncated", Skipped: 1}
	}
	if err != nil {
		return Batch{Status: "unreadable", Skipped: 1}
	}
	if len(data) == 0 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return Batch{Status: "partial", Skipped: 1}
	}
	b := Batch{Status: "read"}
	switch {
	case name == "METADATA":
		b.metadata(m, string(data))
	case name == "poetry.lock" || name == "uv.lock":
		b.toml(m, string(data), name == "uv.lock")
	case name == "Pipfile.lock":
		b.pipfile(m, data)
	case strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt"):
		for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
			if len(line) > maxLine || !m.Active() {
				b.limit()
				break
			}
			line = strings.TrimSpace(line)
			pkg, version, ok := strings.Cut(line, "==")
			if !ok {
				b.gap()
				continue
			}
			b.add(m, pkg, version, false)
			if b.Status == "truncated" {
				break
			}
		}
	default:
		return Batch{Status: "unsupported", Skipped: 1}
	}
	return b
}

func (b *Batch) metadata(m contract.Meter, data string) {
	var name, version, last string
	for line := range strings.SplitSeq(data, "\n") {
		if len(line) > maxLine || !m.Active() {
			b.limit()
			return
		}
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			break // Description is not part of the header.
		}
		if line[0] == ' ' || line[0] == '\t' {
			if last == "name" || last == "version" {
				b.gap()
				return
			}
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			b.gap()
			return
		}
		value = strings.TrimSpace(value)
		last = strings.ToLower(key)
		switch last {
		case "metadata-version":
			switch value {
			case "1.0", "1.1", "1.2", "2.0", "2.1", "2.2", "2.3", "2.4", "2.5":
			default:
				b.Status, b.Skipped = "unsupported", 1
				return
			}
		case "name", "version":
			if value == "" || last == "name" && name != "" || last == "version" && version != "" {
				b.gap()
				return
			}
			if last == "name" {
				name = value
			} else {
				version = value
			}
		}
	}
	b.add(m, name, version, false)
}

// Only the two dependency maps contribute packages. Bound and visit every
// other value as well, including hashes, sources and ignored nested objects.
func (b *Batch) pipfile(m contract.Meter, data []byte) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	groups, count := 0, 0
	unsupported := false
	var walk func(int, string, string) bool
	walk = func(depth int, role, name string) bool {
		t, err := d.Token()
		if err != nil || !m.Active() {
			return false
		}
		delim, container := t.(json.Delim)
		if role != "" && delim != '{' {
			return false
		}
		if !container {
			return true
		}
		if depth >= maxDepth {
			b.limit()
			return false
		}
		seen := map[string]bool{}
		version := ""
		unresolved := false
		for d.More() {
			count++
			if count > maxEntries*4 || !m.Active() {
				b.limit()
				return false
			}
			key := ""
			if delim == '{' {
				token, err := d.Token()
				var ok bool
				key, ok = token.(string)
				if err != nil || !ok || len(key) > 4096 || seen[key] {
					return false
				}
				if !m.Reserve(64 + int64(len(key))) {
					b.limit()
					return false
				}
				seen[key] = true
			}
			child := ""
			switch {
			case role == "root" && (key == "default" || key == "develop"):
				child = key
				groups++
			case role == "root" && key == "_meta":
				child = "meta"
			case role == "root":
				b.gap()
			case role == "meta" && key == "pipfile-spec":
				value, err := d.Token()
				if err != nil || value != json.Number("6") {
					unsupported = true
					return false
				}
				continue
			case role == "default" || role == "develop":
				index := len(b.Entries)
				if !walk(depth+1, "entry", key) {
					return false
				}
				scope := "runtime"
				if role == "develop" {
					scope = "development"
				}
				b.mark(index, scope)
				continue
			case role == "entry" && key == "version":
				value, err := d.Token()
				if err != nil {
					return false
				}
				v, ok := value.(string)
				if !ok {
					return false
				}
				version, _ = strings.CutPrefix(v, "==")
				if version == v {
					version = ""
				}
				continue
			case role == "entry" && (key == "git" || key == "path" || key == "file" || key == "url"):
				unresolved = true
			}
			if !walk(depth+1, child, key) {
				return false
			}
		}
		if role == "entry" {
			b.add(m, name, version, unresolved)
		}
		_, err = d.Token()
		return err == nil
	}
	ok := walk(0, "root", "")
	if unsupported {
		*b = Batch{Status: "unsupported", Skipped: 1}
	} else if _, err := d.Token(); !ok || err != io.EOF || groups == 0 {
		b.gap()
	}
}
