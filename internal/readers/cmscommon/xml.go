package cmscommon

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"
)

// XMLVersion accepts only a direct child of the specified root. Magento
// stores its version in an attribute of that child. No DTDs, includes,
// processing instructions or external schemas. FirstSpirit and Joomla
// allow XML escapes outside their evidence fields.
func (s *Scan) XMLVersion(data []byte, root, child, attribute string) string {
	return Version(s.xmlValue(data, root, child, attribute))
}

// JoomlaProject checks the direct author of a validated extension manifest.
// Author text never leaves this predicate.
func (s *Scan) JoomlaProject(data []byte) bool {
	return s.xmlValue(data, "extension", "author", "") == "Joomla! Project"
}

// ModuleName is private input for the module allowlist or keyed identity.
func (s *Scan) ModuleName(data []byte) string {
	return s.xmlValue(data, "module", "name", "")
}

func (s *Scan) xmlValue(data []byte, root, child, attribute string) string {
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	module := root == "module"
	joomla := s.system == "joomla" && root == "extension"
	if (!module && !joomla && bytes.IndexByte(data, '&') >= 0) || bytes.Contains(data, []byte("<!DOCTYPE")) {
		return ""
	}
	// Bound attribute allocation before the decoder builds a StartElement.
	if bytes.Count(data, []byte("=")) > 2048 {
		s.Skip(1)
		return ""
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	depth := 0
	var opened, found, reading bool
	var authorSeen, versionSeen, protected, hasText bool
	var version, namespace string
	for count := 0; ; count++ {
		if depth > 32 || count >= 16000 || !s.input.Budget.Active() {
			s.Skip(1)
			return ""
		}
		start := d.InputOffset()
		token, err := d.Token()
		if err == io.EOF && depth == 0 && found {
			return strings.TrimSpace(version)
		}
		if err != nil {
			return ""
		}
		switch t := token.(type) {
		case xml.Directive:
			return ""
		case xml.ProcInst:
			if count != 0 || t.Target != "xml" {
				return ""
			}
		case xml.StartElement:
			if module && depth == 0 {
				for _, a := range t.Attr {
					if a.Name == (xml.Name{Local: "xmlns"}) {
						namespace = a.Value
					}
				}
			}
			if reading || protected || t.Name.Space != namespace {
				return ""
			}
			if depth == 0 {
				if opened || t.Name != (xml.Name{Space: namespace, Local: root}) {
					return ""
				}
				opened = true
			}
			depth++
			// Either direct field can affect the decision to omit a bundled
			// component. Validate both even when looking up just one.
			if joomla && depth == 2 {
				switch t.Name {
				case xml.Name{Local: "author"}:
					if authorSeen {
						return ""
					}
					authorSeen, protected = true, true
				case xml.Name{Local: "version"}:
					if versionSeen {
						return ""
					}
					versionSeen, protected = true, true
				}
				if protected && bytes.IndexByte(data[start:d.InputOffset()], '&') >= 0 {
					return ""
				}
			}
			target := depth == 2 && t.Name == (xml.Name{Space: namespace, Local: child})
			if target {
				if found {
					return ""
				}
				found = true
				reading = attribute == ""
			}
			seen := make(map[xml.Name]bool)
			for _, a := range t.Attr {
				if seen[a.Name] || joomla && a.Name.Space != "" {
					return ""
				}
				seen[a.Name] = true
				switch a.Name {
				case xml.Name{Local: "href"}, xml.Name{Local: "schemaLocation"}, xml.Name{Local: "base"}:
					return ""
				case xml.Name{Space: "http://www.w3.org/2001/XMLSchema-instance", Local: "noNamespaceSchemaLocation"}:
					if !strings.HasPrefix(a.Value, "urn:magento:") {
						return ""
					}
				default:
					if a.Name.Space != "" && a.Name.Space != "xmlns" {
						return ""
					}
				}
				if target && a.Name == (xml.Name{Local: attribute}) {
					version = a.Value
				}
			}
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) != 0 {
				return ""
			}
			if protected {
				if hasText || bytes.IndexByte(data[start:d.InputOffset()], '&') >= 0 {
					return ""
				}
				hasText = true
			}
			if reading {
				if module && bytes.IndexByte(data[start:d.InputOffset()], '&') >= 0 {
					return ""
				}
				if version != "" || len(t) > 64 && (child != "name" || len(t) > 240) {
					return ""
				}
				version = string(t)
			}
		case xml.EndElement:
			if depth == 2 {
				reading, protected, hasText = false, false, false
			}
			depth--
		}
	}
}
