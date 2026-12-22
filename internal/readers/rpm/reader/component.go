package reader

import (
	"bytes"
	"errors"
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/header"
)

type distribution struct{ id, version string }

var (
	osID      = regexp.MustCompile(`^(rhel|fedora|centos|rocky|almalinux|ol|amzn|sles|opensuse-leap)$`)
	osVersion = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,3}){0,2}$`)
)

func release(files contract.View) distribution {
	const limit = 64 << 10
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		var d distribution
		err := files.WithFile(p, contract.Limits{Read: limit, Memory: 2 << 20}, func(f contract.File) error {
			data, err := contract.ReadAll(f, limit)
			if err != nil {
				return err
			}
			d = parseRelease(data)
			if d.id == "" {
				return contract.ErrUnreadable
			}
			return nil
		})
		if errors.Is(err, contract.ErrNotExist) {
			continue
		}
		if err != nil {
			return distribution{}
		}
		return d
	}
	return distribution{}
}

func parseRelease(data []byte) distribution {
	var d distribution
	if bytes.IndexByte(data, 0) >= 0 {
		return d
	}
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" || strings.TrimSpace(key) != key || seen[key] || len(seen) >= 512 {
			return distribution{}
		}
		seen[key] = true
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		switch key {
		case "ID":
			d.id = value
		case "VERSION_ID":
			d.version = value
		}
	}
	if !osID.MatchString(d.id) || !osVersion.MatchString(d.version) {
		return distribution{}
	}
	return d
}

// header.Read and parseRelease constrain these fields to ASCII. In this
// alphabet the only escaped bytes are '+' outside EVR and '^' anywhere.
// Match the collector's bom.Purl ordering and encoding.
func component(p header.Package, d distribution) contract.Component {
	url := "pkg:rpm/"
	if d.id != "" {
		url += d.id + "/"
	}
	url += strings.ReplaceAll(p.Name, "+", "%2B") + "@" + strings.ReplaceAll(p.EVR, "^", "%5E") + "?arch=" + p.Arch
	if d.id != "" {
		url += "&distro=" + d.id + "-" + d.version
	}
	if p.SourceRPM != "" {
		url += "&upstream=" + strings.ReplaceAll(strings.ReplaceAll(p.SourceRPM, "+", "%2B"), "^", "%5E")
	}
	c := contract.Component{Type: "library", BOMRef: url, Purl: url, Name: p.Name, Version: p.EVR}
	add := func(key, value string) {
		if value != "" {
			c.Properties = append(c.Properties, contract.Property{Name: key, Value: value})
		}
	}
	major, _, _ := strings.Cut(d.version, ".")
	if evidence := p.OriginEvidence(d.id, major); evidence != "" {
		add("secmon:package-origin", "distro")
		add("secmon:origin-evidence", evidence)
	} else {
		add("secmon:package-origin", "unknown")
	}
	add("secmon:rpm-vendor", p.Vendor)
	add("secmon:rpm-key-id", p.ClaimedKeyID)
	return c
}
