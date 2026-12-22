package identity

import (
	"regexp"
	"strings"
	"time"
)

// Only exact paths from the frozen index qualify. Never grant a namespace.
type moduleList map[string]bool

var publicModules = func() moduleList {
	list := moduleList{}
	for module := range strings.FieldsSeq(publicPaths) {
		list[module] = true
	}
	return list
}()

var modulePart = regexp.MustCompile("^[A-Za-z0-9_~-][A-Za-z0-9._~-]*$")

func (list moduleList) allows(module string) bool {
	if !list[module] {
		return false
	}
	for part := range strings.SplitSeq(module, "/") {
		if !modulePart.MatchString(part) || strings.HasSuffix(part, ".") || strings.Contains(part, "..") || ipLike.MatchString(part) {
			return false
		}
	}
	return true
}

var (
	goBase     = regexp.MustCompile("^v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$")
	goRevision = regexp.MustCompile("^([0-9]{14})-[0-9a-f]{12}$")
	goPrePart  = regexp.MustCompile("^(0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)$")
)

// Check the three canonical pseudo-version forms from the Go module
// reference. Offline readers cannot verify repository ancestry or commit time.
func goVersion(version string) bool {
	version, incompatible := strings.CutSuffix(version, "+incompatible")
	base, suffix, pseudo := strings.Cut(version, "-")
	numbers := goBase.FindStringSubmatch(base)
	if numbers == nil || incompatible && (numbers[1] == "0" || numbers[1] == "1") {
		return false
	}
	if !pseudo {
		return true
	}
	parts := strings.Split(suffix, ".")
	last := len(parts) - 1
	match := goRevision.FindStringSubmatch(parts[last])
	if match == nil {
		return false
	}
	if _, err := time.Parse("20060102150405", match[1]); err != nil {
		return false
	}
	if last == 0 {
		return numbers[2] == "0" && numbers[3] == "0" && !incompatible
	}
	if parts[last-1] != "0" {
		return false
	}
	if last == 1 {
		return numbers[3] != "0"
	}
	for _, part := range parts[:last-1] {
		if !goPrePart.MatchString(part) {
			return false
		}
	}
	return true
}
