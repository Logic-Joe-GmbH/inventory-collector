package detect

import (
	"errors"
	"io"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

const (
	maxRuleBytes          = 1 << 20
	maxContainerListBytes = 4 << 20
	maxContainers         = 2000
)

// What a rule may capture: something of the form of a version and nothing
// else. Numbers separated by dots, at least two, then at most two short
// suffixes made of a known word and a few digits ("10.1.34", "9.0.0.M1",
// "2.4.58-1", "8.0.0-rc2"). Passwords, tokens and hashes do not have this form;
// a pattern that captures other text yields no version.
var capturedVersion = regexp.MustCompile(
	`^[0-9]{1,5}(\.[0-9]{1,8}){1,4}([.+~_-]?(alpha|beta|rc|RC|M|GA|ga|Final|final|RELEASE|release|SP|sp|p|patch|build|b|a|pre|dev|LTS|lts)?[0-9]{0,4}){0,2}$`)

// productComponent applies one rule: the first megabyte of one file, one
// pattern, one captured version. Nothing else of the file leaves the function.
func productComponent(files fsaccess.FS, rule config.ProductRule) (bom.Component, string) {
	component := bom.Component{Type: "application", BOMRef: "product:" + rule.Name, Name: rule.Name}
	file, err := files.Open(rule.File)
	if errors.Is(err, fs.ErrNotExist) {
		return component, StatusAbsent
	}
	if err != nil {
		return component, StatusUnreadable
	}
	data, err := io.ReadAll(io.LimitReader(file, maxRuleBytes+1))
	file.Close()
	if err != nil {
		return component, StatusUnreadable
	}
	larger := len(data) > maxRuleBytes
	if larger {
		data = data[:maxRuleBytes]
	}
	match := rule.Regexp.FindSubmatch(data)
	if match == nil || !capturedVersion.Match(match[1]) || len(match[1]) > 40 {
		if larger {
			// The version may stand further down: the file was not read to its end.
			return component, StatusTruncated
		}
		// Read, and the product states no version there: known product, unknown version.
		return component, StatusRead
	}
	component.Version = string(match[1])
	if rule.CPEVendor != "" {
		component.CPE = "cpe:2.3:a:" + rule.CPEVendor + ":" + rule.CPEProduct + ":" +
			strings.ToLower(component.Version) + ":*:*:*:*:*:*:*"
	}
	return component, StatusRead
}

var (
	containerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	imagePath     = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*$`)
	imageTag      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	imageDigest   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	registryHost  = regexp.MustCompile(`^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$`)
)

type image struct {
	registry, path, tag, digest string
	names                       []string
}

// parseImage splits "registry/path:tag@digest". The registry is recognized as
// Docker does: the first element with a dot or a port, or "localhost".
func parseImage(reference string) (image, bool) {
	var img image
	rest := reference
	if at := strings.Index(rest, "@"); at >= 0 {
		img.digest = rest[at+1:]
		rest = rest[:at]
		if !imageDigest.MatchString(img.digest) {
			return img, false
		}
	}
	if first, remainder, ok := strings.Cut(rest, "/"); ok &&
		(strings.ContainsAny(first, ".:") || first == "localhost") {
		if !registryHost.MatchString(first) {
			return img, false
		}
		img.registry, rest = first, remainder
	}
	if colon := strings.LastIndex(rest, ":"); colon >= 0 {
		img.tag = rest[colon+1:]
		rest = rest[:colon]
		if !imageTag.MatchString(img.tag) {
			return img, false
		}
	}
	img.path = rest
	return img, imagePath.MatchString(rest) && len(rest) <= 255
}

// containerComponents reads the list the administrator provides: one line per
// container with name, image and digest, separated by tabs. Every line of
// another shape is dropped as a whole and only counted, so that a list written
// in a raw form (with environment variables, for example) yields nothing.
func containerComponents(files fsaccess.FS, path string, keepRegistry bool, now time.Time, maxAge time.Duration) (components []bom.Component, status string, skipped int) {
	info, err := files.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, StatusAbsent, 0
	}
	if err != nil {
		return nil, StatusUnreadable, 0
	}
	if info.Size > maxContainerListBytes {
		return nil, StatusTooLarge, 0
	}
	data, err := fsaccess.ReadLimited(files, path, maxContainerListBytes)
	if err != nil {
		return nil, StatusUnreadable, 0
	}
	byKey := map[string]*image{}
	var order []string
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 3 || !containerName.MatchString(fields[0]) {
			skipped++
			continue
		}
		img, ok := parseImage(fields[1])
		digest := fields[2]
		if digest == "-" {
			digest = ""
		}
		if !ok || (digest != "" && !imageDigest.MatchString(digest)) ||
			(img.digest != "" && digest != "" && img.digest != digest) {
			skipped++
			continue
		}
		if digest != "" {
			img.digest = digest
		}
		if !keepRegistry {
			img.registry = ""
		}
		key := img.registry + "\x00" + img.path + "\x00" + img.tag + "\x00" + img.digest
		if img.digest != "" {
			// One image, whatever it is called: the digest names the content.
			key = lastSegment(img.path) + "\x00" + img.digest
		}
		existing, known := byKey[key]
		if !known {
			if len(order) >= maxContainers {
				skipped++
				continue
			}
			copied := img
			byKey[key], existing = &copied, &copied
			order = append(order, key)
		}
		existing.names = append(existing.names, fields[0])
	}
	for _, key := range order {
		img := byKey[key]
		name := img.path
		if img.registry != "" {
			name = img.registry + "/" + img.path
		}
		sort.Strings(img.names)
		component := bom.Component{
			Type: "container", Name: name, Version: img.tag,
			Properties: []bom.Property{{Name: PropContainerNames, Value: strings.Join(img.names, ",")}},
		}
		ref := "container:" + name
		if img.tag != "" {
			ref += ":" + img.tag
		}
		if img.digest != "" {
			hex := strings.TrimPrefix(img.digest, "sha256:")
			component.Hashes = []bom.Hash{{Alg: "SHA-256", Content: hex}}
			qualifiers := map[string]string{"tag": img.tag}
			if img.registry != "" {
				qualifiers["repository_url"] = strings.ToLower(name)
			}
			component.Purl = bom.Purl("oci", "", lastSegment(img.path), img.digest, qualifiers)
			ref += "@" + img.digest
		}
		component.BOMRef = ref
		components = append(components, component)
	}
	switch {
	case now.Sub(info.ModTime) > maxAge:
		// The administrator's timer has stopped writing: the list says what ran then, not now.
		return components, StatusStale, skipped
	case skipped > 0:
		return components, StatusTruncated, skipped
	}
	return components, StatusRead, 0
}

func lastSegment(path string) string {
	return path[strings.LastIndex(path, "/")+1:]
}
