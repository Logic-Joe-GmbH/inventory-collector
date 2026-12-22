package jslock

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Classification only, as in detect. This is never proof for NoNames.
var tarball = regexp.MustCompile("(?i)^https?://[^?#]+/-/(@[^/]+/)?[^/]+[.]tgz([?#].*)?$|^https?://npm[.]pkg[.]github[.]com/download/")

func nonRegistry(source string) bool { return source != "" && !tarball.MatchString(source) }

func scalar(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	switch s[0] {
	case '"':
		value, _ := strconv.Unquote(s)
		return value
	case '\'':
		if len(s) < 2 || s[len(s)-1] != '\'' {
			return ""
		}
		return s[1 : len(s)-1]
	}
	return s
}

func splitID(s string) (string, string) {
	s = strings.TrimPrefix(s, "/")
	if i := strings.LastIndexByte(s, '@'); i > 0 {
		return s[:i], s[i+1:]
	}
	if i := strings.LastIndexByte(s, '/'); i > 0 {
		return s[:i], s[i+1:]
	}
	return "", ""
}

// textLock accepts only the line-oriented mappings emitted by the package
// managers. No YAML aliases, merge keys, multiline scalars or tag evaluation.
func textLock(m contract.Meter, data string, yarn bool) (b Batch) {
	b.Status = "read"
	var format, section, field, resolution string
	var current Package
	var project, parent, dep string
	g := graph{meter: m, aliases: map[string]string{}, children: map[string][]edge{}}
	workspace := false
	// Never let an unfinished graph leak version-bearing selectors as locations.
	defer func() {
		if b.Status == "truncated" {
			b.Entries = nil
		}
	}()
	havePackages := false
	flush := func() bool {
		if current.Name == "" {
			return true
		}
		if format != "1" && yarn {
			if strings.HasPrefix(resolution, current.Name+"@workspace:") {
				workspace = true
				for _, e := range g.children[current.Location] {
					g.link("", e.name, e.target, false)
				}
				return true
			}
			name, release := splitID(resolution)
			if strings.HasPrefix(resolution, current.Name+"@") && !strings.HasPrefix(resolution, current.Name+"@npm:") {
				current.Unresolved = true
			} else if name != current.Name || release != "npm:"+current.Version {
				b.gap("partial")
				return true
			}
		}
		return b.add(m, current, false)
	}
	lines := 0
	for raw := range strings.SplitSeq(data, "\n") {
		lines++
		if g.exhausted || len(raw) > maxLine || lines > 1_000_000 || !m.Active() {
			b.gap("truncated")
			return b
		}
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if yarn && strings.HasPrefix(line, "# yarn lockfile v") {
				if line != "# yarn lockfile v1" || format != "" {
					return Batch{Status: "unsupported", Skipped: 1}
				}
				format = "1"
			}
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if indent > 2*maxDepth {
			b.gap("truncated")
			return b
		}
		if indent%2 != 0 || strings.Contains(raw, "\t") || strings.ContainsAny(line[:1], "&*!|>") {
			b.gap("partial")
			continue
		}
		if indent == 0 {
			if !flush() {
				return b
			}
			current, field, resolution = Package{}, "", ""
			project, parent, dep = "", "", ""
			if !yarn {
				key, value, ok := strings.Cut(line, ":")
				if !ok {
					b.gap("partial")
					continue
				}
				section = key
				switch key {
				case "lockfileVersion":
					if format != "" {
						b.gap("partial")
					}
					format = scalar(value)
					switch format {
					case "5.3", "5.4", "6.0", "6.1", "9.0":
					default:
						return Batch{Status: "unsupported", Skipped: 1}
					}
				case "packages":
					if havePackages || (strings.TrimSpace(value) != "" && strings.TrimSpace(value) != "{}") {
						b.gap("partial")
					}
					havePackages = true
				case "settings", "importers", "snapshots", "overrides", "dependencies", "devDependencies", "optionalDependencies", "specifiers", "patchedDependencies", "catalogs":
				default:
					b.gap("partial")
				}
				continue
			}
			if !strings.HasSuffix(line, ":") {
				b.gap("partial")
				continue
			}
			section = strings.TrimSuffix(line, ":")
			if section == "__metadata" {
				if format != "" {
					b.gap("partial")
				}
				continue
			}
			for selector := range strings.SplitSeq(section, ", ") {
				selector = strings.Trim(selector, "\"'")
				if current.Location == "" {
					current.Location = selector
					current.Name, _, _ = strings.Cut(selector, "@")
					if strings.HasPrefix(selector, "@") {
						part, _, _ := strings.Cut(selector[1:], "@")
						current.Name = "@" + part
					}
				}
				if !m.Reserve(96) {
					b.gap("truncated")
					return b
				}
				if _, exists := g.aliases[selector]; exists {
					b.gap("partial")
				}
				g.aliases[selector] = current.Location
			}
			if current.Location == current.Name || !nodeName.MatchString(current.Name) || format == "" {
				b.gap("partial")
				current.Name = ""
			}
			continue
		}
		if !yarn {
			key, value, _ := strings.Cut(line, ":")
			key, value = scalar(key), scalar(value)
			switch section {
			case "importers":
				switch indent {
				case 2:
					project, field = key, ""
				case 4:
					field, dep = key, ""
				case 6:
					dep = key
					if dependencyGroup(field) && value != "" {
						g.pnpm("", project, dep, value, field == "devDependencies")
					}
				case 8:
					if dependencyGroup(field) && key == "version" {
						g.pnpm("", project, dep, value, field == "devDependencies")
					}
				}
			case "dependencies", "devDependencies", "optionalDependencies":
				if indent == 2 {
					dep = key
					if value != "" {
						g.pnpm("", "", dep, value, section == "devDependencies")
					}
				} else if indent == 4 && key == "version" {
					g.pnpm("", "", dep, value, section == "devDependencies")
				}
			case "packages", "snapshots":
				switch indent {
				case 2:
					parent, field = pnpmID(key), ""
				case 4:
					field = key
					if section == "packages" && key == "dev" {
						switch value {
						case "true":
							current.scope = "development"
						case "false":
							current.scope = "runtime"
						default:
							b.gap("partial")
						}
					}
				case 6:
					if field == "dependencies" || field == "optionalDependencies" {
						g.pnpm(parent, "", key, value, false)
					}
				}
			}
			if section == "packages" && indent == 2 {
				if !flush() {
					return b
				}
				current = Package{}
				key, ok := strings.CutSuffix(strings.TrimSuffix(line, " {}"), ":")
				if !ok {
					b.gap("partial")
					continue
				}
				key, _, _ = strings.Cut(scalar(key), "(")
				name, v := splitID(key)
				current = Package{Name: name, Version: v, Location: pnpmID(key)}
				if name == "" {
					b.gap("partial")
				}
			} else if section == "packages" && indent >= 4 && current.Name != "" {
				if strings.Contains(line, "tarball:") {
					_, url, _ := strings.Cut(line, "tarball:")
					url, _, _ = strings.Cut(url, ",")
					current.Unresolved = current.Unresolved || nonRegistry(scalar(strings.TrimSuffix(url, "}")))
				}
				if strings.Contains(line, "repo:") || strings.Contains(line, "directory:") || strings.Contains(line, "type: git") {
					current.Unresolved = true
				}
				if !strings.Contains(line, ":") && !strings.HasPrefix(line, "- ") {
					b.gap("partial")
				}
			} else if section == "" || !strings.Contains(line, ":") && !strings.HasPrefix(line, "- ") {
				b.gap("partial")
			}
			continue
		}
		key, value, _ := strings.Cut(line, " ")
		key = scalar(strings.TrimSuffix(key, ":"))
		value = scalar(value)
		if section == "__metadata" {
			switch key {
			case "version":
				if format != "" || indent != 2 {
					b.gap("partial")
				}
				switch value {
				case "4", "5", "6", "8", "10":
					format = value
				default:
					return Batch{Status: "unsupported", Skipped: 1}
				}
			case "cacheKey":
			default:
				b.gap("partial")
			}
			continue
		}
		if indent == 2 {
			field = key
			switch key {
			case "version":
				if current.Version != "" || value == "" {
					b.gap("partial")
				}
				current.Version = value
			case "resolution":
				if resolution != "" {
					b.gap("partial")
				}
				resolution = value
			case "dependencies", "optionalDependencies", "peerDependencies", "dependenciesMeta", "peerDependenciesMeta", "bin":
				if value != "" && value != "{}" {
					b.gap("partial")
				}
			case "resolved", "integrity", "checksum", "languageName", "linkType", "conditions":
				if key == "resolved" {
					current.Unresolved = current.Unresolved || nonRegistry(value)
				}
				if value == "" {
					b.gap("partial")
				}
			default:
				b.gap("partial")
			}
		} else if indent == 4 && (field == "dependencies" || field == "optionalDependencies" || field == "peerDependencies") {
			if !nodeName.MatchString(key) || len(key) > 214 || value == "" {
				b.gap("partial")
			} else if len(current.Dependencies) >= maxEntries || !m.Reserve(48+int64(len(key))) {
				b.gap("truncated")
				return b
			} else {
				current.Dependencies = append(current.Dependencies, strings.Clone(key))
				if field != "peerDependencies" {
					g.link(current.Location, key, key+"@"+value, false)
				}
			}
		} else if field != "bin" && field != "dependenciesMeta" && field != "peerDependenciesMeta" {
			b.gap("partial")
		}
	}
	flush()
	if format == "" || (!yarn && !havePackages) || (yarn && len(b.Entries) == 0 && !workspace) {
		b.gap("partial")
	}
	g.assign(&b, yarn && format == "1")
	return b
}

func dependencyGroup(field string) bool {
	return field == "dependencies" || field == "devDependencies" || field == "optionalDependencies"
}
