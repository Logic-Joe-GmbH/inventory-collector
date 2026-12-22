package runtimes

import (
	"regexp"
	"strings"
)

// Only literal values. The rest of a header (including NODE_TAG, line
// continuations and expression macros) is never evaluated.
var (
	phpVersion = regexp.MustCompile("^\"([0-9]{1,4})[.]([0-9]{1,4})[.]([0-9]{1,4})((RC|alpha|beta)[0-9]{1,3}|-dev)?\"$")
	pyVersion  = regexp.MustCompile("^\"(3[.][0-9]{1,3}[.][0-9]{1,4}((a|b|rc)[0-9]{1,3})?)\"$")
	jdkVersion = regexp.MustCompile("^\"(1[.]8[.]0_[0-9]{1,5}|[0-9]{1,3}([.][0-9]{1,5}){0,3})\"$")
	number     = regexp.MustCompile("^(0|[1-9][0-9]{0,4})$")
)

type product struct {
	name, version string
}

func parse(kind, text string) product {
	keys := []string{"JAVA_VERSION", "IMPLEMENTOR"}
	switch kind {
	case "php":
		keys = []string{"PHP_VERSION", "PHP_MAJOR_VERSION", "PHP_MINOR_VERSION", "PHP_RELEASE_VERSION"}
	case "python":
		keys = []string{"PY_VERSION"}
	case "nodejs":
		keys = []string{"NODE_MAJOR_VERSION", "NODE_MINOR_VERSION", "NODE_PATCH_VERSION"}
	}
	values := make(map[string]string)
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.Trim(line, " \t\r")
		if kind != "jdk" {
			if !strings.HasPrefix(line, "#define ") && !strings.HasPrefix(line, "#define\t") {
				continue
			}
			line = strings.TrimLeft(line[len("#define"):], " \t")
		}
		for _, key := range keys {
			rest, found := strings.CutPrefix(line, key)
			if !found || len(rest) == 0 {
				continue
			}
			if kind == "jdk" {
				if rest[0] != '=' {
					continue
				}
				rest = rest[1:]
			} else if rest[0] != ' ' && rest[0] != '\t' {
				continue
			}
			if _, duplicate := values[key]; duplicate {
				return product{}
			}
			values[key] = strings.Trim(rest, " \t")
		}
	}
	switch kind {
	case "php":
		if parts := phpVersion.FindStringSubmatch(values[keys[0]]); parts != nil {
			for i, key := range keys[1:] {
				if value, ok := values[key]; ok && value != parts[i+1] {
					return product{}
				}
			}
			return product{kind, strings.Trim(parts[0], "\"")}
		}
	case "python":
		if parts := pyVersion.FindStringSubmatch(values[keys[0]]); parts != nil {
			return product{kind, parts[1]}
		}
	case "nodejs":
		var parts []string
		for _, key := range keys {
			if !number.MatchString(values[key]) {
				return product{}
			}
			parts = append(parts, values[key])
		}
		return product{kind, strings.Join(parts, ".")}
	case "jdk":
		parts := jdkVersion.FindStringSubmatch(values["JAVA_VERSION"])
		if parts == nil {
			return product{}
		}
		switch values["IMPLEMENTOR"] {
		case "\"Eclipse Adoptium\"":
			return product{"temurin", parts[1]}
		case "\"Oracle Corporation\"":
			return product{"oracle", parts[1]}
		case "\"Debian\"", "\"Alpine\"", "\"Red Hat, Inc.\"", "\"Ubuntu\"", "\"OpenJDK\"":
			return product{"openjdk", parts[1]}
		}
	}
	return product{}
}
