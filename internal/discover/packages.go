package discover

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/apt"
)

func databasePrefix(id string) string {
	switch id {
	case "packages":
		return "pkg:deb/"
	case "packages:rpm":
		return "pkg:rpm/"
	case "packages:apk":
		return "pkg:apk/"
	}
	return ""
}

func offerField(p bom.Property) bool {
	switch p.Name {
	case "secmon:package-held", "secmon:candidate-version", "secmon:candidate-pocket", "secmon:candidate-result":
		return true
	}
	return false
}

// The discovery account cannot replace the sender's dpkg inventory. Keep
// its offers separate even when every installed package has a candidate.
func recordDatabase(inv *inventory, t detect.Target, r readers.Target) error {
	t.RefPrefix = databasePrefix(t.ID)
	if t.RefPrefix == "" {
		return invalid
	}
	t.Candidates = r.Candidates
	t.CandidateReasons = slices.Clone(r.CandidateReasons)
	for _, src := range r.Sources {
		s := detect.PackageSource{Origin: src.Origin, Suite: src.Suite, Pocket: src.Pocket, Date: src.Date.UTC().Format(time.RFC3339)}
		if !src.ValidUntil.IsZero() {
			s.ValidUntil = src.ValidUntil.UTC().Format(time.RFC3339)
		}
		if !slices.Contains(t.Sources, s) {
			t.Sources = append(t.Sources, s)
		}
	}
	inv.Targets = append(inv.Targets, t)
	for _, c := range r.Components {
		if t.ID == "packages" {
			c.Properties = slices.DeleteFunc(slices.Clone(c.Properties), func(p bom.Property) bool { return !offerField(p) })
		}
		inv.Components = append(inv.Components, c)
	}
	return nil
}

var sourceSuite = regexp.MustCompile("^[a-z][a-z0-9-]{0,47}$")
var candidateVersion = regexp.MustCompile("^([0-9]+:)?[0-9A-Za-z][0-9a-zA-Z.+~-]{0,127}$")
var rpmKey = regexp.MustCompile("^[0-9a-f]{16}$")

func pocket(s string) bool {
	switch s {
	case "release", "security", "updates", "pro_infra", "pro_apps", "backports", "other":
		return true
	}
	return false
}
func sourceDate(raw string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, raw)
	return t, err == nil && t.Year() >= 1970 && t.UTC().Format(time.RFC3339) == raw
}

func validSources(t detect.Target) bool {
	if t.ID != "packages" || t.Kind != detect.KindPackageDatabase {
		return t.Candidates == "" && t.CandidateReasons == nil && t.Sources == nil
	}
	if t.Status != "read" && t.Status != "partial" && (t.Status != "truncated" || t.Candidates == "") {
		return t.Candidates == "" && t.CandidateReasons == nil && t.Sources == nil
	}
	if !slices.Contains([]string{"read", "stale", "unavailable"}, t.Candidates) || len(t.Sources) > 128 {
		return false
	}
	if t.Candidates == "stale" {
		if !slices.Equal(t.CandidateReasons, []string{"lists_stale"}) {
			return false
		}
	} else if t.CandidateReasons != nil {
		return false
	}
	if t.Candidates != "unavailable" && len(t.Sources) == 0 {
		return false
	}
	for i, s := range t.Sources {
		if !slices.Contains([]string{"Debian", "Ubuntu", "UbuntuESM", "UbuntuESMApps", "other"}, s.Origin) || !sourceSuite.MatchString(s.Suite) || !pocket(s.Pocket) || slices.Contains(t.Sources[:i], s) {
			return false
		}
		if (s.Origin == "other") != (s.Pocket == "other") || s.Pocket == "other" && s.Suite != "other" {
			return false
		}
		date, ok := sourceDate(s.Date)
		if !ok {
			return false
		}
		if s.ValidUntil != "" {
			end, ok := sourceDate(s.ValidUntil)
			if !ok || t.Candidates == "read" && !end.After(date) {
				return false
			}
		}
	}
	return true
}

func validOffer(t detect.Target, c bom.Component) bool {
	props, ok := properties(c)
	if !ok {
		return false
	}
	for _, p := range c.Properties {
		if !offerField(p) || p.Value == "" {
			return false
		}
	}
	if held := props["secmon:package-held"]; held != "" && held != "true" {
		return false
	}
	version, kind := props["secmon:candidate-version"], props["secmon:candidate-pocket"]
	switch props["secmon:candidate-result"] {
	case "unknown":
		return version == "" && kind == ""
	case "none_newer":
		return t.Candidates == "read" && version == "" && kind == ""
	case "newer":
		return t.Candidates == "read" && len(version) <= 128 && candidateVersion.MatchString(version) && !strings.HasSuffix(version, "-") && apt.CompareDebVersions(version, c.Version) > 0 && kind != "other" && slices.ContainsFunc(t.Sources, func(s detect.PackageSource) bool { return s.Pocket == kind })
	}
	return false
}

// ApplyPackageOffers joins only on the complete PURL, including the version,
// architecture, source and distribution. The same Found may be used twice
// when the sender retries with a smaller body.
// Return the number of unmatched rows without changing the generation
// that is compared again before each request.
func (f *Found) ApplyPackageOffers(doc *bom.Document, targets []detect.Target) int {
	if f.debTarget == nil {
		return 0
	}
	for i := range targets {
		t := &targets[i]
		if t.ID != "packages" || t.Kind != detect.KindPackageDatabase {
			continue
		}
		t.Candidates = "unavailable"
		if t.Status != "read" || f.debTarget.Status != "read" {
			return len(f.debOffers)
		}
		matches := 0
		for i := range doc.Components {
			c := &doc.Components[i]
			if values, ok := f.debOffers[c.Purl]; ok && c.Purl == c.BOMRef && c.Type == "library" {
				c.Properties = append(c.Properties, values...)
				matches++
			}
		}
		t.Candidates = f.debTarget.Candidates
		t.CandidateReasons = slices.Clone(f.debTarget.CandidateReasons)
		t.Sources = slices.Clone(f.debTarget.Sources)
		return len(f.debOffers) - matches
	}
	return len(f.debOffers)
}
