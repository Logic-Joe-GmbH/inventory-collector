package containers

import (
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

// Labels are projections of already validated instances, never key inputs.
func (c instance) serviceLabel(names *identity.Policy, key identity.SlotKey) string {
	if !c.Verified {
		return ""
	}
	p := c.Identity
	owner := p.Project
	if p.Kind != "compose" {
		owner = p.UUID
	}
	role, err := names.Local(identity.Service, key, p.Role, identity.Verified)
	if err != nil || role.Label == "" || owner == "" || nameless.MatchString(owner) {
		return ""
	}
	return owner + "/" + role.Label
}

var imageLabel = regexp.MustCompile("^[a-z0-9][a-z0-9._:/@-]{0,199}$")
var address = regexp.MustCompile("(^|[/:])[0-9]+([.][0-9]+){3}($|[/:@])")

func (c instance) imageLabel(names *identity.Policy, key identity.SlotKey) string {
	if !imageLabel.MatchString(c.Image) || address.MatchString(c.Image) || strings.Contains(c.Image, strings.TrimPrefix(c.ImageID, "sha256:")) || strings.Contains(c.Image, c.ID) {
		return ""
	}
	ref, _, _ := strings.Cut(c.Image, "@")
	host, rest, qualified := strings.Cut(ref, "/")
	if qualified {
		// Registry addresses outside the public list and ports stay local.
		if c.Scope == "registry" {
			ref = rest
		} else if strings.ContainsAny(host, ".:") || host == "localhost" {
			return ""
		}
	}
	repo, tag, _ := strings.Cut(ref, ":")
	if nameless.MatchString(tag) {
		return ""
	}
	for component := range strings.SplitSeq(repo, "/") {
		if nameless.MatchString(component) {
			return ""
		}
		for token := range strings.SplitSeq(component, ".") {
			label, err := names.Local(identity.Image, key, token, identity.Verified)
			if err != nil || label.Label == "" {
				return ""
			}
		}
	}
	return c.Image
}

// Bound the vote count by the already bounded number of instances.
type votes struct {
	counts map[string]int
	best   string
}

func (v *votes) add(label string) {
	if v.counts == nil {
		v.counts = make(map[string]int)
	}
	v.counts[label]++
	if v.counts[label] > v.counts[v.best] || v.counts[label] == v.counts[v.best] && label < v.best {
		v.best = label
	}
}
