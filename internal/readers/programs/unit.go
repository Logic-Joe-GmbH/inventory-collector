package programs

import (
	"path"
	"strings"
	"unicode/utf8"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	maxUnit = 256 << 10
	maxLine = 16 << 10
	maxPath = 4095
)

// Only a single literal filename. Never split a command into arguments or
// interpret quoting, environment variables, specifiers or shell syntax.
func executable(value string) string {
	var ignore, override, literal, privilege bool
	for len(value) > 0 && value[0] != '/' {
		var flag *bool
		switch value[0] {
		case '-':
			flag = &ignore
		case '@':
			flag = &override
		case ':':
			flag = &literal
		case '+', '!':
			flag = &privilege
			if strings.HasPrefix(value, "!!") {
				value = value[1:]
			}
		default:
			return ""
		}
		if *flag {
			return ""
		}
		*flag = true
		value = value[1:]
	}
	if len(value) < 2 || len(value) > maxPath || path.Clean(value) != value {
		return ""
	}
	for i := range len(value) {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/._+-", rune(c))) {
			return ""
		}
	}
	switch path.Base(value) {
	case "sh", "bash", "dash", "ash", "ksh", "zsh", "csh", "tcsh", "fish", "env":
		return ""
	}
	return value
}

// Unit files have no version field. Reject unknown syntax, continuations
// (including a fake directive following one), and ambiguous replacements.
// A reset makes the unit ambiguous. This is not a systemd evaluator.
func unit(data string, budget contract.Meter) (string, string) {
	if len(data) > maxUnit {
		return "", "truncated"
	}
	if !utf8.ValidString(data) || strings.ContainsRune(data, 0) {
		return "", "unsupported"
	}
	var service bool
	var program string
	for raw := range strings.SplitSeq(data, "\n") {
		if len(raw) > maxLine || !budget.Active() {
			return "", "truncated"
		}
		line := strings.Trim(raw, " \t\r")
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasSuffix(line, "\\") || strings.ContainsRune(line, '\r') {
			return "", "partial"
		}
		if line[0] == '[' {
			if !strings.HasSuffix(line, "]") {
				return "", "unsupported"
			}
			service = line == "[Service]"
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return "", "unsupported"
		}
		if !service {
			continue
		}
		switch strings.TrimSpace(key) {
		case "ExecStart":
			value = strings.TrimLeft(value, " \t")
			if end := strings.IndexAny(value, " \t"); end >= 0 {
				value = value[:end]
			}
			if len(value) > maxPath+5 || len(strings.TrimLeft(value, "-@:+!")) > maxPath {
				return "", "truncated"
			}
			if program != "" || value == "" {
				return "", "partial"
			}
			program = executable(value)
			if program == "" {
				return "", "partial"
			}
		case "RootDirectory", "RootImage", "BindPaths", "BindReadOnlyPaths", "TemporaryFileSystem",
			"ExtensionImages", "ExtensionDirectories", "MountImages":
			return "", "partial"
		}
	}
	if program == "" {
		return "", "unsupported"
	}
	return strings.Clone(program), "read"
}
