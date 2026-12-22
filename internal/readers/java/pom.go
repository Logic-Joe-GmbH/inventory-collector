package java

import (
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

// At most 400 bytes of group and artifact, 100 of version, plus slice growth.
const pomCost = 768

type pomEntry struct {
	group, name, ver string
	canonical        bool
}

func parsePom(data []byte) (pomEntry, bool) {
	values := map[string]string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || (k != "artifactId" && k != "version" && k != "groupId") {
			continue
		}
		if _, exists := values[k]; exists {
			return pomEntry{}, false
		}
		values[k] = strings.TrimSpace(v)
	}
	p := pomEntry{group: values["groupId"], name: values["artifactId"], ver: values["version"]}
	return p, p.group != "" && p.name != "" && len(p.group)+len(p.name) <= 400 && version.MatchString(p.ver)
}

// Match the complete release, including a supported build classifier.
// Never use order, a group allowlist or an artifact name alone to pick an owner.
func (p pomEntry) matches(filename string) bool {
	suffix, ok := strings.CutPrefix(filename, p.name+"-"+p.ver)
	return ok && (suffix == ".jar" || suffix == "-runner.jar" || suffix == "-shaded.jar" || suffix == "-all.jar")
}

func (s *scan) coordinates(key identity.InstanceKey, filename string, poms []pomEntry, count int, outer, valid bool) {
	owner := -1
	if outer && count > 1 {
		matches := 0
		for i, p := range poms {
			if !s.in.Budget.Active() {
				s.gap(limit)
				return
			}
			if !p.canonical {
				valid = false
			}
			if p.matches(filename) {
				if _, err := s.in.Names.Maven(key, p.group, p.name, true); err != nil {
					valid = false
				}
				owner = i
				matches++
			}
		}
		if !valid || count != len(poms) || matches != 1 {
			// Keep every candidate under the outer archive's naming policy.
			owner = -1
			s.result.Reason = "identity_unknown"
			s.coordinateGap(nil)
		}
	}
	for i, p := range poms {
		if !s.in.Budget.Active() {
			s.gap(limit)
			return
		}
		s.component(key, p.group, p.name, p.ver, outer && (owner < 0 || owner == i), false)
	}
}
