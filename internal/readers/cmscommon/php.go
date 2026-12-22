package cmscommon

import (
	"regexp"
	"strings"
)

// Literal accepts one complete declaration only. Reject multiline strings
// and heredocs instead of trying to interpret PHP. Ignore comment bodies.
func Literal(data []byte, declaration *regexp.Regexp) string {
	var result string
	block := false
	for line := range strings.SplitSeq(string(data), "\n") {
		if block {
			if _, after, end := strings.Cut(line, "*/"); end {
				block = false
				line = after
			} else {
				continue
			}
		}
		var quote byte
		for i := 0; i < len(line); i++ {
			if quote != 0 {
				if line[i] == '\\' {
					i++
				} else if line[i] == quote {
					quote = 0
				}
				continue
			}
			switch {
			case line[i] == '\'' || line[i] == '"' || line[i] == '`':
				quote = line[i]
			case strings.HasPrefix(line[i:], "<<<"):
				return ""
			case strings.HasPrefix(line[i:], "/*"):
				end := strings.Index(line[i+2:], "*/")
				if end < 0 {
					block = true
					line = line[:i]
				} else {
					i += end + 3
				}
			case line[i] == '#' || strings.HasPrefix(line[i:], "//"):
				line = line[:i]
			}
		}
		if quote != 0 {
			return ""
		}
		if match := declaration.FindStringSubmatch(strings.TrimSpace(line)); match != nil {
			if result != "" || match[1] == "" {
				return ""
			}
			result = match[1]
		}
	}
	return result
}

var versionLine = regexp.MustCompile(`^'version'\s*=>\s*'([^']+)'\s*,$`)

func ArrayVersion(data []byte) string {
	return Version(Literal(data, versionLine))
}
