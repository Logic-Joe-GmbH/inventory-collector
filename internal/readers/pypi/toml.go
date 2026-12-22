package pypi

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// A restricted TOML grammar. Ancillary values are consumed, never evaluated.
// This also prevents a header in a comment or array becoming a package.
var (
	bare        = regexp.MustCompile("^[A-Za-z0-9_-]+$")
	sectionName = regexp.MustCompile("^(package|metadata|manifest|options)([.][A-Za-z0-9_-]+)*$")
	integer     = regexp.MustCompile("^(0|[1-9][0-9]*)$")
)

type scanner struct {
	rest    string
	meter   contract.Meter
	limited bool
	values  int
	capture func(int, string, string)
}

func (s *scanner) space(multiline bool) {
	for {
		s.rest = strings.TrimLeft(s.rest, " \t\r")
		if multiline && strings.HasPrefix(s.rest, "#") {
			_, s.rest, _ = strings.Cut(s.rest, "\n")
		} else if multiline && strings.HasPrefix(s.rest, "\n") {
			s.rest = s.rest[1:]
		} else {
			return
		}
	}
}

func (s *scanner) take(c byte) bool {
	if len(s.rest) == 0 || s.rest[0] != c {
		return false
	}
	s.rest = s.rest[1:]
	return true
}

func (s *scanner) quoted() (string, bool) {
	if len(s.rest) == 0 || s.rest[0] != '"' && s.rest[0] != '\'' {
		return "", false
	}
	quote := s.rest[0]
	escaped := false
	for i := 1; i < len(s.rest); i++ {
		c := s.rest[i]
		switch {
		case c == quote:
			raw := s.rest[:i+1]
			s.rest = s.rest[i+1:]
			if !escaped {
				return raw[1:i], true
			}
			// Only the common TOML/Go escapes below are admissible.
			// Unquote validates Unicode digits and scalar values.
			value, err := strconv.Unquote(raw)
			return value, err == nil
		case c == '\\' && quote == '"':
			escaped = true
			i++
			if i >= len(s.rest) || !strings.ContainsRune("btnfr\"\\uU", rune(s.rest[i])) {
				return "", false
			}
		case c < ' ' && c != '\t' || c == 127:
			return "", false
		}
	}
	return "", false
}

func (s *scanner) key() bool {
	i := strings.IndexAny(s.rest, "=\n")
	if i < 0 || s.rest[i] != '=' || !bare.MatchString(strings.TrimSpace(s.rest[:i])) {
		return false
	}
	s.rest = s.rest[i+1:]
	s.space(false)
	return true
}

func (s *scanner) value(depth int, field string) bool {
	s.values++
	if depth > maxDepth || s.values > maxEntries || !s.meter.Active() {
		s.limited = true
		return false
	}
	if len(s.rest) == 0 {
		return false
	}
	switch s.rest[0] {
	case '"', '\'':
		text, ok := s.quoted()
		if ok && s.capture != nil {
			s.capture(depth, field, text)
		}
		return ok
	case '[', '{':
		if depth == maxDepth {
			s.limited = true
			return false
		}
		array := s.rest[0] == '['
		end := byte('}')
		if array {
			end = ']'
		}
		s.rest = s.rest[1:]
		s.space(array)
		if s.take(end) {
			return true
		}
		for {
			key := ""
			if !array {
				start := s.rest
				if !s.key() {
					return false
				}
				key, _, _ = strings.Cut(start, "=")
			}
			if !s.value(depth+1, strings.TrimSpace(key)) {
				return false
			}
			s.space(array)
			if s.take(end) {
				return true
			}
			if !s.take(',') {
				return false
			}
			s.space(array)
			if array && s.take(end) {
				return true
			}
		}
	default:
		i := strings.IndexAny(s.rest, " \t\r\n#]},")
		if i < 0 {
			i = len(s.rest)
		}
		token := s.rest[:i]
		s.rest = s.rest[i:]
		return token == "true" || token == "false" || integer.MatchString(token)
	}
}

func (b *Batch) toml(m contract.Meter, data string, uv bool) {
	for raw := range strings.SplitSeq(data, "\n") {
		if len(raw) > maxLine || !m.Active() {
			b.limit()
			return
		}
	}
	s := scanner{rest: data, meter: m}
	var pkg Package
	var section string
	active, source, registry := false, false, false
	var project, inlineSource bool
	var scope string
	var deps, dev, runtime []string
	children := map[string][]string{}
	entries := 0
	flush := func() {
		if active {
			if project {
				runtime = append(runtime, deps...)
			} else {
				index := len(b.Entries)
				b.add(m, pkg.Name, pkg.Version, pkg.Unresolved || source && !registry)
				b.mark(index, scope)
				if index < len(b.Entries) && len(deps) != 0 {
					name := b.Entries[index].Name
					children[name] = append(children[name], deps...)
				}
			}
			deps, scope, project, inlineSource = nil, "", false, false
			pkg = Package{}
			active, source, registry = false, false, false
		}
	}
	for {
		s.space(true)
		if !m.Active() {
			b.limit()
			return
		}
		if s.rest == "" {
			break
		}
		if s.rest[0] == '[' {
			line, rest, _ := strings.Cut(s.rest, "\n")
			s.rest = rest
			header, _, _ := strings.Cut(line, "#")
			section = strings.TrimSpace(header)
			start, end := "[", "]"
			if strings.HasPrefix(section, "[[") {
				start, end = "[[", "]]"
			}
			name := strings.TrimSuffix(strings.TrimPrefix(section, start), end)
			if !strings.HasSuffix(section, end) || !sectionName.MatchString(name) || section == "[package]" {
				b.gap()
			}
			if section == "[[package]]" {
				flush()
				if b.Status == "truncated" {
					return
				}
				active = true
				entries++
				if entries > maxEntries {
					b.limit()
					return
				}
			} else if section == "[package.source]" && active {
				source = true
			}
			continue
		}
		key, _, _ := strings.Cut(s.rest, "=")
		if !s.key() {
			b.gap()
			return
		}
		key = strings.TrimSpace(key)
		switch {
		case section == "[[package]]" && (key == "name" || key == "version"):
			text, valid := s.quoted()
			if !valid || text == "" || key == "name" && pkg.Name != "" || key == "version" && pkg.Version != "" {
				b.gap()
				return
			}
			if key == "name" {
				pkg.Name = text
			} else {
				pkg.Version = text
			}
		case section == "[package.source]" && active && key == "type":
			kind, ok := s.quoted()
			if !ok {
				b.gap()
				return
			}
			if kind == "legacy" || kind == "registry" {
				registry = true
			} else {
				pkg.Unresolved = true
			}
		case section == "" && uv && key == "version":
			if !s.take('1') || len(s.rest) > 0 && s.rest[0] >= '0' && s.rest[0] <= '9' {
				*b = Batch{Status: "unsupported", Skipped: 1}
				return
			}
		case section == "[metadata]" && key == "lock-version":
			v, _ := s.quoted()
			switch v {
			case "1.0", "1.1", "2.0", "2.1":
			default:
				*b = Batch{Status: "unsupported", Skipped: 1}
				return
			}
		default:
			s.capture = nil
			if section == "[[package]]" && key == "source" {
				if inlineSource {
					b.gap()
					return
				}
				inlineSource = true
				// Only the single registry key identifies an index. Consume
				// the whole inline table through the bounded grammar below.
				probe := s
				table := probe.take('{')
				probe.space(false)
				field, _, _ := strings.Cut(probe.rest, "=")
				field = strings.TrimSpace(field)
				first := table && probe.key()
				value, quoted := probe.quoted()
				probe.space(false)
				single := first && quoted && probe.take('}')
				project = uv && single && value == "." && (field == "editable" || field == "virtual")
				if !single || field != "registry" {
					pkg.Unresolved = true
				}
			}
			if uv && active && (section == "[[package]]" && key == "dependencies" ||
				section == "[package.dev-dependencies]" && project && key == "dev") {
				s.capture = func(depth int, field, value string) {
					if depth != 2 || field != "name" || len(value) > 214 || !validName.MatchString(value) {
						return
					}
					if !m.Reserve(192 + int64(len(value))) {
						s.limited = true
						return
					}
					if section == "[package.dev-dependencies]" {
						dev = append(dev, canonical(value))
					} else {
						deps = append(deps, canonical(value))
					}
				}
			}
			if !uv && section == "[[package]]" && (key == "groups" || key == "category") {
				s.capture = func(depth int, field, value string) {
					if key == "groups" && depth == 1 || key == "category" && depth == 0 {
						if value == "main" {
							scope = "runtime"
						} else if value == "dev" && scope == "" {
							scope = "development"
						} else if value != "dev" {
							scope = "unknown"
						}
					}
				}
			}
			if !s.value(0, "") || s.limited {
				if s.limited {
					b.limit()
				} else {
					b.gap()
				}
				return
			}
		}
		s.space(false)
		if len(s.rest) > 0 && s.rest[0] != '\n' && s.rest[0] != '#' {
			b.gap()
			return
		}
	}
	if entries == 0 {
		b.gap()
		return
	}
	flush()
	if uv && len(dev) != 0 {
		// Traverse the two closures independently. A production path wins.
		if !m.Reserve(192 * int64(len(b.Entries))) {
			b.limit()
			return
		}
		prod, test := reach(runtime, children), reach(dev, children)
		for i, entry := range b.Entries {
			if prod[entry.Name] {
				b.mark(i, "runtime")
			} else if test[entry.Name] {
				b.mark(i, "development")
			}
		}
	}
}

func reach(queue []string, children map[string][]string) map[string]bool {
	seen := map[string]bool{}
	for i := 0; i < len(queue); i++ {
		name := queue[i]
		if !seen[name] {
			seen[name] = true
			queue = append(queue, children[name]...)
		}
	}
	return seen
}
