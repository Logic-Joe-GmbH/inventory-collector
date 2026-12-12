package bom

import (
	"sort"
	"strings"
)

// escape percent-encodes like encodeURIComponent, which the package URL
// library of the platform uses; keep lists further characters left as they are.
func escape(value, keep string) string {
	const hexDigits = "0123456789ABCDEF"
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			strings.IndexByte("-_.~!*'()", c) >= 0, strings.IndexByte(keep, c) >= 0:
			out.WriteByte(c)
		default:
			out.WriteByte('%')
			out.WriteByte(hexDigits[c>>4])
			out.WriteByte(hexDigits[c&15])
		}
	}
	return out.String()
}

// Purl builds a package URL in the canonical form of the specification:
// qualifiers sorted by key, empty ones left out. namespace may contain "/".
func Purl(kind, namespace, name, version string, qualifiers map[string]string) string {
	var out strings.Builder
	out.WriteString("pkg:")
	out.WriteString(kind)
	out.WriteByte('/')
	if namespace != "" {
		for _, segment := range strings.Split(namespace, "/") {
			out.WriteString(escape(segment, ""))
			out.WriteByte('/')
		}
	}
	out.WriteString(escape(name, ""))
	if version != "" {
		out.WriteByte('@')
		out.WriteString(escape(version, ":+"))
	}
	keys := make([]string, 0, len(qualifiers))
	for key, value := range qualifiers {
		if value != "" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for i, key := range keys {
		if i == 0 {
			out.WriteByte('?')
		} else {
			out.WriteByte('&')
		}
		out.WriteString(key)
		out.WriteByte('=')
		out.WriteString(escape(qualifiers[key], ":/"))
	}
	return out.String()
}

// NpmPurl splits "@scope/name" into namespace and name. The name in a package
// URL of npm is lower case; the spelling of the registry stays in the name of
// the component. Without a version the URL still names the package.
func NpmPurl(name, version string) string {
	name = strings.ToLower(name)
	if strings.HasPrefix(name, "@") {
		if scope, rest, ok := strings.Cut(name, "/"); ok && rest != "" {
			return Purl("npm", scope, rest, version, nil)
		}
	}
	return Purl("npm", "", name, version, nil)
}
