package apt

import (
	"errors"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func Slot() contract.Spec {
	return contract.Spec{
		Family: "apt", Group: "packages", Kind: "package_database", Target: "packages",
		Read: read, Owned: owned,
		Files: []string{
			statusFile, fragments + "/*", journal + "/[0-9]*", infoDir + "/*.list",
		},
		Dirs: []string{fragments, journal, infoDir},
		SideFiles: []string{
			"/etc/os-release", "/usr/lib/os-release",
			lists + "/*_InRelease", lists + "/*_Release",
			lists + "/*_Packages", lists + "/*_Packages.gz",
		},
		SideDirs: []string{lists},
	}
}

func failed(status string) contract.Result {
	if status == "truncated" {
		return contract.Result{Status: status, Skipped: 1}
	}
	return contract.Result{Status: status}
}

func failure(err error) string {
	switch {
	case errors.Is(err, contract.ErrNotExist):
		return "absent"
	case errors.Is(err, contract.ErrTooLarge), errors.Is(err, contract.ErrBudget):
		return "truncated"
	default:
		return "unreadable"
	}
}

func read(in contract.Input) contract.Result {
	// Fixed scratch for the line buffer, gzip window and bounded release table.
	if !in.Budget.Reserve(4 << 20) {
		return failed("truncated")
	}
	defer in.Budget.Release(4 << 20)
	db, status := database(in)
	if status != "read" {
		return failed(status)
	}
	os, osStatus := system(in)
	if osStatus != "read" {
		return failed("unreadable")
	}
	result := contract.Result{Status: "read", Candidates: "unavailable"}
	if db.skipped != 0 {
		result.Status, result.Skipped = "partial", db.skipped
	}
	noLists := inspectLists(in, db, os, &result)
	seen := map[string]bool{}
	for _, key := range db.order {
		if !in.Budget.Active() {
			return failed("truncated")
		}
		p := db.installed[key]
		if p == nil || p.removed {
			continue
		}
		component := p.component(os, result.Candidates, noLists && in.Slot != identity.Host && in.Slot != "")
		if seen[component.BOMRef] {
			result.Status = "truncated"
			result.Skipped++
			continue
		}
		seen[component.BOMRef] = true
		result.Components = append(result.Components, component)
	}
	return result
}

// The coordinate alphabet needs only these two escapes in a Debian PURL.
// As in detect.debComponents, only Multi-Arch: same changes the identity.
func (p *pkg) component(os release, candidates string, image bool) contract.Component {
	namespace := ""
	if os.id != "" {
		namespace = os.id + "/"
	}
	url := "pkg:deb/" + namespace + strings.ReplaceAll(p.name, "+", "%2B") + "@" + p.version + "?"
	if p.multi {
		url += "arch=" + p.arch + "&"
	}
	if os.version != "" {
		url += "distro=" + os.id + "-" + os.version + "&"
	}
	url += "upstream=" + strings.ReplaceAll(p.source, "+", "%2B")
	if p.sourceVersion != p.version {
		url += "%40" + strings.ReplaceAll(p.sourceVersion, "+", "%2B")
	}
	c := contract.Component{Type: "library", BOMRef: url, Purl: url, Name: p.name, Version: p.version}
	add := func(key, value string) {
		if value != "" {
			c.Properties = append(c.Properties, contract.Property{Name: "secmon:" + key, Value: value})
		}
	}
	origin, repository, evidence := "unknown", "", ""
	switch {
	case p.exact != "" && os.version != "":
		origin, repository, evidence = "distro", p.exact, "exact_version"
	case p.foreignExact:
		origin = "upstream"
	case candidates == "read" && !p.foreign && p.newer() && os.version != "":
		origin, repository, evidence = "distro", p.bestOrigin, "package_candidate"
	case image && os.version != "" && ((os.id == "ubuntu" && strings.Contains(p.version, "ubuntu")) ||
		(os.id == "debian" && strings.Contains(p.version, "deb"+os.version+"u"))):
		origin, evidence = "distro", "image_package_db"
	}
	add("package-origin", origin)
	add("origin-repository", repository)
	add("origin-evidence", evidence)
	add("package-state", p.state)
	if p.held {
		add("package-held", "true")
	}
	switch {
	case candidates != "read" || p.best == "":
		add("candidate-result", "unknown")
	case p.newer():
		add("candidate-result", "newer")
		add("candidate-version", p.best)
		add("candidate-pocket", p.pocket)
	default:
		add("candidate-result", "none_newer")
	}
	return c
}

func (p *pkg) newer() bool {
	return p.best != "" && CompareDebVersions(p.best, p.version) > 0
}
