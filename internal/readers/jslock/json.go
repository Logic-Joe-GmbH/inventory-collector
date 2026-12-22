package jslock

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// In-place, length preserving. A comma in a string or an empty array
// containing only a comma must never turn malformed evidence into valid JSON.
func bunCommas(data []byte) {
	quoted, escaped := false, false
	last, before := -1, byte(0)
	for i, c := range data {
		if quoted {
			if !escaped && c == '"' {
				quoted = false
			}
			escaped = !escaped && c == '\\'
			continue
		}
		switch c {
		case ' ', '\n', '\r', '\t':
			continue
		case '"':
			quoted = true
		case '}', ']':
			if last >= 0 && data[last] == ',' && before != '[' && before != '{' && before != ',' {
				data[last] = ' '
			}
		}
		if last >= 0 {
			before = data[last]
		}
		last = i
	}
}

// Decode bounded objects without encoding/json's case folding or silent
// last-key-wins behaviour. Duplicate npm installation rows are evidence,
// not overrides. No other duplicate is unambiguous.
type object map[string]any
type rows map[string][]object

type document struct {
	decoder *json.Decoder
	meter   contract.Meter
	held    int64
	limited bool
	npm     bool
}

func (d *document) value(depth int, packages bool) (any, bool) {
	t, err := d.decoder.Token()
	if err != nil {
		return nil, false
	}
	delim, container := t.(json.Delim)
	if !container {
		return t, true
	}
	if depth >= maxDepth {
		d.limited = true
		return nil, false
	}
	var array []any
	var fields object
	var records rows
	if delim == '{' {
		if packages {
			records = rows{}
		} else {
			fields = object{}
		}
	}
	for count := 0; d.decoder.More(); count++ {
		if count >= maxEntries || !d.meter.Reserve(192) {
			d.limited = true
			return nil, false
		}
		d.held += 192
		key := ""
		if delim == '{' {
			token, err := d.decoder.Token()
			var ok bool
			key, ok = token.(string)
			if !ok || err != nil || len(key) > 4096 {
				return nil, false
			}
			if _, duplicate := fields[key]; duplicate {
				return nil, false
			}
		}
		v, ok := d.value(depth+1, d.npm && depth == 0 && key == "packages")
		if !ok {
			return nil, false
		}
		switch {
		case delim == '[':
			array = append(array, v)
		case packages:
			row, ok := v.(object)
			if !ok {
				return nil, false
			}
			records[key] = append(records[key], row)
		default:
			fields[key] = v
		}
	}
	if _, err := d.decoder.Token(); err != nil {
		return nil, false
	}
	if delim == '[' {
		return array, true
	}
	if packages {
		return records, true
	}
	return fields, true
}

func (o object) text(key string) string {
	s, _ := o[key].(string)
	return s
}

func keys[V any](obj map[string]V) []string {
	names := make([]string, 0, len(obj))
	for key := range obj {
		names = append(names, key)
	}
	slices.Sort(names)
	return names
}

func jsonLock(m contract.Meter, data []byte, name string) Batch {
	if name == "bun.lock" {
		bunCommas(data)
	}
	d := document{decoder: json.NewDecoder(bytes.NewReader(data)), meter: m,
		npm: name == ".package-lock.json" || name == "package-lock.json"}
	defer func() { m.Release(d.held) }()
	d.decoder.UseNumber()
	root, ok := d.value(0, false)
	if d.limited {
		return Batch{Status: "truncated", Skipped: 1}
	}
	if _, end := d.decoder.Token(); !ok || end != io.EOF {
		return Batch{Status: "partial", Skipped: 1}
	}
	obj, _ := root.(object)
	b := Batch{Status: "read"}
	v, _ := obj["lockfileVersion"].(json.Number)
	switch name {
	case "package.json":
		b.add(m, Package{Name: obj.text("name"), Version: obj.text("version")}, false)
	case "package-lock.json", ".package-lock.json":
		records, ok := obj["packages"].(rows)
		switch {
		case v != "" && v != "2" && v != "3":
			b.gap("unsupported")
		case v == "" || !ok:
			b.gap("partial")
		default:
			b.npm(m, records)
		}
	case "bun.lock":
		packages, ok := obj["packages"].(object)
		switch {
		case v != "" && v != "0" && v != "1" && v != "2":
			b.gap("unsupported")
		case v == "" || !ok:
			b.gap("partial")
		default:
			for _, key := range keys(packages) {
				a, _ := packages[key].([]any)
				if len(a) < 2 {
					b.gap("partial")
					continue
				}
				id, _ := a[0].(string)
				i := strings.LastIndexByte(id, '@')
				if i < 1 {
					b.gap("partial")
					continue
				}
				source, ok := a[1].(string)
				// Bun encodes the chain of ancestors in the key (parent/name).
				if strings.HasPrefix(id[i+1:], "workspace:") {
					continue
				}
				if !bunLocation.MatchString(key) {
					b.gap("partial")
					continue
				}
				if !b.add(m, Package{Name: id[:i], Version: id[i+1:], Location: key, Unresolved: !ok || nonRegistry(source)}, false) {
					break
				}
			}
		}
	default:
		if v != "" {
			b.gap("unsupported")
			break
		}
		packages, ok := obj["packages"].([]any)
		if name == "installed.json" && obj == nil {
			packages, ok = root.([]any)
		}
		if !ok {
			b.gap("partial")
			break
		}
		b.composer(m, packages, "runtime")
		if dev, exists := obj["packages-dev"]; exists && name == "composer.lock" {
			if a, ok := dev.([]any); ok {
				start := len(b.Entries)
				b.composer(m, a, "development")
				b.composerGroups(start)
			} else {
				b.gap("partial")
			}
		}
	}
	return b
}

// A coordinate present in both groups is a runtime dependency. Different
// versions in the two groups are evidence of a conflict, not an ordering.
func (b *Batch) composerGroups(start int) {
	runtime := map[string]map[string]*Package{}
	for i := range b.Entries[:start] {
		p := &b.Entries[i]
		if runtime[p.Name] == nil {
			runtime[p.Name] = map[string]*Package{}
		}
		runtime[p.Name][p.Version] = p
	}
	keep := b.Entries[:start]
	for _, p := range b.Entries[start:] {
		if main := runtime[p.Name][p.Version]; main != nil {
			// Runtime wins for scope, but not for contradictory type evidence.
			if main.Kind != p.Kind {
				main.Kind = ""
			}
			continue
		}
		if runtime[p.Name] != nil {
			b.gap("partial")
			p.Location = "packages-dev"
		}
		keep = append(keep, p)
	}
	b.Entries = keep
}

var bunLocation = regexp.MustCompile("^(@?[a-zA-Z0-9][a-zA-Z0-9._-]*/)*[a-zA-Z0-9][a-zA-Z0-9._-]*$")

func (b *Batch) npm(m contract.Meter, records rows) {
	// Workspace links refer to another row of this document. Never follow
	// the link on disk or treat the target path as a package name.
	workspace := map[string]bool{}
	for key, group := range records {
		if len(group) == 1 && group[0]["link"] == true && strings.HasPrefix(key, "node_modules/") {
			name := strings.TrimPrefix(key, "node_modules/")
			target := group[0].text("resolved")
			if nodeName.MatchString(name) && len(records[target]) == 1 && localRow(target) && !strings.Contains(target, "node_modules/") {
				if !m.Reserve(96) {
					b.gap("truncated")
					return
				}
				workspace[target] = true
			}
		}
	}
	for _, key := range keys(records) {
		if key == "" {
			continue
		}
		i := strings.LastIndex(key, "node_modules/")
		if i < 0 && workspace[key] {
			continue
		}
		if i < 0 || !localRow(key) || (i != 0 && key[i-1] != '/') {
			b.gap("partial")
			continue
		}
		name := key[i+len("node_modules/"):]
		group := records[key]
		if len(group) == 1 && group[0]["link"] == true && workspace[group[0].text("resolved")] {
			group = records[group[0].text("resolved")]
		}
		if actual := group[0].text("name"); actual != "" {
			name = actual
		}
		p := Package{Name: name, Version: group[0].text("version"), Location: key, scope: "development"}
		conflict := false
		for _, row := range group {
			if !m.Active() {
				b.gap("truncated")
				return
			}
			if !m.Reserve(96 + int64(len(row.text("resolved")))) {
				b.gap("truncated")
				return
			}
			record := identity.Evidence{Name: name, Version: row.text("version"), Source: row.text("resolved")}
			p.Unresolved = p.Unresolved || nonRegistry(record.Source)
			if row["dev"] != true {
				if row["devOptional"] == true && p.scope != "runtime" {
					p.scope = ""
				} else if row["devOptional"] != true {
					p.scope = "runtime"
				}
			}
			if _, explicit := row["name"]; explicit {
				record.Name = row.text("name")
			}
			if record.Version != p.Version || record.Name != p.Name {
				conflict = true
			}
			if row["link"] != nil && row["link"] != false {
				p.Unresolved = true
				p.Evidence = append(p.Evidence, identity.Evidence{})
				b.gap("partial")
			}
			p.Evidence = append(p.Evidence, record)
		}
		if len(group) > 1 {
			b.gap("partial")
			if conflict {
				continue
			}
		}
		if !b.add(m, p, false) {
			return
		}
	}
}

func localRow(key string) bool {
	return key != "" && key != "." && key != ".." && !strings.HasPrefix(key, "../") &&
		!path.IsAbs(key) && path.Clean(key) == key && !strings.ContainsAny(key, "\\:")
}

var token = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")

func (b *Batch) composer(m contract.Meter, packages []any, scope string) {
	for _, raw := range packages {
		row, _ := raw.(object)
		extra, _ := row["extra"].(object)
		p := Package{Name: strings.ToLower(row.text("name")), Version: row.text("version"), scope: scope}
		dist, _ := row["dist"].(object)
		source, _ := row["source"].(object)
		p.Unresolved = strings.HasPrefix(p.Version, "dev-") || strings.HasSuffix(p.Version, "-dev") ||
			dist.text("type") == "path" || dist == nil && source.text("url") != ""
		if kind := row.text("type"); token.MatchString(kind) {
			p.Kind = kind
		}
		if installer := extra.text("installer-name"); token.MatchString(installer) {
			p.Installer = installer
		}
		if !b.add(m, p, true) {
			return
		}
	}
}
