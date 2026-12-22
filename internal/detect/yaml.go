package detect

import (
	"errors"
	"strings"
)

// yamlNode is a node of the small part of YAML that pnpm writes into its
// lockfile: nested block mappings with scalar values. Flow collections,
// sequences and block scalars are kept as opaque nodes; the collector does not
// need their content.
type yamlNode struct {
	scalar   string
	opaque   bool
	keys     []string
	children map[string]*yamlNode
}

// mapping also recognizes the empty flow map used for leaf snapshots.
// Nonempty flow collections cannot establish a dependency graph.
func (n *yamlNode) mapping() bool {
	return n != nil && n.children != nil
}

// child returns the entry of a mapping; nil-safe, so lookups can be chained.
func (n *yamlNode) child(key string) *yamlNode {
	if n == nil || n.children == nil {
		return nil
	}
	return n.children[key]
}

var errYAML = errors.New("not the YAML subset of a pnpm lockfile")

const maxYAMLDepth = 16

type yamlLine struct {
	indent  int
	content string
}

func (l yamlLine) isItem() bool {
	return l.content == "-" || strings.HasPrefix(l.content, "- ")
}

// parseYAMLDocuments reads the documents of a file. Anything outside the
// subset is an error: a lockfile is never read halfway.
func parseYAMLDocuments(data []byte) ([]*yamlNode, error) {
	var documents []*yamlNode
	var lines []yamlLine
	finish := func() error {
		if len(lines) == 0 {
			return nil
		}
		parser := yamlParser{lines: lines}
		root, err := parser.mapping(lines[0].indent, 1)
		if err != nil {
			return err
		}
		if parser.pos != len(lines) {
			return errYAML
		}
		documents = append(documents, root)
		lines = nil
		return nil
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, " \r")
		if line == "---" || strings.HasPrefix(line, "--- ") || line == "..." {
			if err := finish(); err != nil {
				return nil, err
			}
			continue
		}
		content := strings.TrimLeft(line, " ")
		if content == "" || content[0] == '#' {
			continue
		}
		if content[0] == '\t' {
			return nil, errYAML
		}
		lines = append(lines, yamlLine{indent: len(line) - len(content), content: content})
	}
	if err := finish(); err != nil {
		return nil, err
	}
	return documents, nil
}

type yamlParser struct {
	lines []yamlLine
	pos   int
}

// skipDeeper skips the lines that belong to an entry whose content is not
// read: continuation lines, block scalars, sequences.
func (p *yamlParser) skipDeeper(indent int, items bool) {
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent > indent || (items && line.indent == indent && line.isItem()) {
			p.pos++
			continue
		}
		return
	}
}

func (p *yamlParser) mapping(indent, depth int) (*yamlNode, error) {
	if depth > maxYAMLDepth {
		return nil, errYAML
	}
	node := &yamlNode{children: map[string]*yamlNode{}}
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent < indent {
			break
		}
		if line.indent > indent || line.isItem() {
			return nil, errYAML
		}
		key, value, ok := splitYAMLEntry(line.content)
		if !ok {
			return nil, errYAML
		}
		if _, exists := node.children[key]; exists {
			return nil, errYAML
		}
		p.pos++
		entry := &yamlNode{}
		switch {
		case value == "":
			if p.pos < len(p.lines) {
				next := p.lines[p.pos]
				switch {
				case next.isItem() && next.indent >= indent:
					entry.opaque = true
					p.skipDeeper(indent, true)
				case next.indent > indent:
					nested, err := p.mapping(next.indent, depth+1)
					if err != nil {
						return nil, err
					}
					entry = nested
				}
			}
		case value == "{}":
			entry.opaque = true // preserve the legacy projection
			entry.children = map[string]*yamlNode{}
		case value[0] == '{' || value[0] == '[' || value[0] == '|' || value[0] == '>':
			entry.opaque = true
			p.skipDeeper(indent, false)
		case value[0] == '&' || value[0] == '*' || value[0] == '!':
			return nil, errYAML // anchors, aliases and tags are not part of a lockfile
		default:
			scalar, ok := unquoteYAML(value)
			if !ok {
				return nil, errYAML
			}
			entry.scalar = scalar
			p.skipDeeper(indent, false) // a plain scalar may continue on deeper lines
		}
		node.keys = append(node.keys, key)
		node.children[key] = entry
	}
	return node, nil
}

// splitYAMLEntry splits "key: value" or "key:"; the key may be quoted.
func splitYAMLEntry(line string) (key, value string, ok bool) {
	rest := ""
	switch line[0] {
	case '\'':
		end := 1
		for {
			index := strings.IndexByte(line[end:], '\'')
			if index < 0 {
				return "", "", false
			}
			end += index + 1
			if end < len(line) && line[end] == '\'' {
				end++ // '' is an escaped quote
				continue
			}
			break
		}
		key = strings.ReplaceAll(line[1:end-1], "''", "'")
		rest = line[end:]
	case '"':
		end := strings.IndexByte(line[1:], '"')
		if end < 0 || strings.Contains(line[1:end+1], `\`) {
			return "", "", false
		}
		key = line[1 : end+1]
		rest = line[end+2:]
	default:
		index := strings.Index(line, ": ")
		if index < 0 {
			if !strings.HasSuffix(line, ":") {
				return "", "", false
			}
			index = len(line) - 1
		}
		key = line[:index]
		rest = line[index:]
	}
	if key == "" || !strings.HasPrefix(rest, ":") {
		return "", "", false
	}
	rest = rest[1:]
	if rest != "" && rest[0] != ' ' {
		return "", "", false
	}
	return key, strings.TrimSpace(rest), true
}

func unquoteYAML(value string) (string, bool) {
	switch value[0] {
	case '\'':
		if len(value) < 2 || value[len(value)-1] != '\'' {
			return "", false
		}
		return strings.ReplaceAll(value[1:len(value)-1], "''", "'"), true
	case '"':
		if len(value) < 2 || value[len(value)-1] != '"' || strings.Contains(value, `\`) {
			return "", false
		}
		return value[1 : len(value)-1], true
	}
	if index := strings.Index(value, " #"); index >= 0 {
		value = strings.TrimSpace(value[:index])
	}
	return value, value != ""
}
