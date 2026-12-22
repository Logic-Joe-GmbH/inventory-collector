package header

import (
	"regexp"
	"strconv"
	"strings"
)

// Package contains only package coordinates and two unverified hints. EVR
// preserves the distinction between an absent epoch and an explicit "0:".
type Package struct {
	Name, EVR, Arch, SourceRPM string
	Vendor, ClaimedKeyID       string
}

type metadata struct {
	text     map[uint32]string
	epoch    uint32
	hasEpoch bool
	keyID    string
}

const maxText = 1024

var (
	packageName  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]*$`)
	architecture = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
	evrPart      = regexp.MustCompile(`^[A-Za-z0-9._+~^]+$`)
	keyVersion   = regexp.MustCompile(`^(?:[a-fA-F0-9]{8}|[a-fA-F0-9]{16}|[a-fA-F0-9]{40})$`)
	keyTime      = regexp.MustCompile(`^[a-fA-F0-9]{8}$`)
	address      = regexp.MustCompile(`(?:^|[^0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:$|[^0-9])`)
)

func (m metadata) packageInfo() (Package, error) {
	n, v, r, a := m.text[name], m.text[version], m.text[release], m.text[arch]
	if n == "" || v == "" || r == "" {
		return Package{}, ErrMissing
	}
	if n == "gpg-pubkey" {
		if a != "" || !keyVersion.MatchString(v) || !keyTime.MatchString(r) {
			return Package{}, ErrCoordinate
		}
		return Package{}, ErrPublicKey
	}
	if a == "" {
		return Package{}, ErrMissing
	}
	if !packageName.MatchString(n) || address.MatchString(n) || !architecture.MatchString(a) ||
		!evrPart.MatchString(v) || !evrPart.MatchString(r) {
		return Package{}, ErrCoordinate
	}
	src, present := m.text[sourceRPM]
	if present && !validSource(src) {
		return Package{}, ErrCoordinate
	}
	evr := v + "-" + r
	if m.hasEpoch {
		evr = strconv.FormatUint(uint64(m.epoch), 10) + ":" + evr
	}
	if len(evr) > maxText {
		return Package{}, ErrFieldSize
	}
	p := Package{Name: n, EVR: evr, Arch: a, SourceRPM: src, ClaimedKeyID: m.keyID}
	// VENDOR is free text. Only return exact public labels.
	if PublicVendor(m.text[vendor]) {
		p.Vendor = m.text[vendor]
	}
	return p, nil
}

func validSource(s string) bool {
	base, ok := strings.CutSuffix(s, ".src.rpm")
	if !ok {
		base, ok = strings.CutSuffix(s, ".nosrc.rpm")
	}
	if !ok {
		return false
	}
	last := strings.LastIndexByte(base, '-')
	if last < 1 || !evrPart.MatchString(base[last+1:]) {
		return false
	}
	prev := strings.LastIndexByte(base[:last], '-')
	return prev > 0 && packageName.MatchString(base[:prev]) && !address.MatchString(base[:prev]) &&
		evrPart.MatchString(base[prev+1:last])
}

type vendorClaim struct {
	osID, major, vendor, keyID string
}

// Public RPM header claims, not trust anchors. RHEL and Fedora retain their
// existing release-independent pairs. Both AlmaLinux 8 issuers occur in BaseOS.
func vendorClaims() []vendorClaim {
	return []vendorClaim{
		{"rhel", "", "Red Hat, Inc.", "199e2f91fd431d51"},
		{"fedora", "", "Fedora Project", "655a4b02f577861e"},
		{"almalinux", "8", "AlmaLinux", "2ae81e8aced7258b"},
		{"almalinux", "8", "AlmaLinux", "51d6647ec21ad6ea"},
		{"almalinux", "9", "AlmaLinux", "d36cb86cb86b3716"},
		{"almalinux", "10", "AlmaLinux", "dee5c11cc2a1e572"},
		{"rocky", "8", "Rocky", "15af5dac6d745a60"},
		{"rocky", "9", "Rocky Enterprise Software Foundation", "702d426d350d275d"},
		{"rocky", "10", "Rocky Enterprise Software Foundation", "5b106c736fedfc85"},
	}
}

// PublicVendor reports whether a VENDOR label may appear in the inventory.
func PublicVendor(label string) bool {
	for _, claim := range vendorClaims() {
		if label == claim.vendor {
			return true
		}
	}
	return false
}

// OriginEvidence requires the ID and major from the measured root's os-release.
// Neither hint authenticates a package or establishes a fix.
func (p Package) OriginEvidence(osID, major string) string {
	for _, s := range []string{p.Name, p.EVR, p.SourceRPM} {
		if strings.Contains(strings.ToLower(s), "epel") {
			return ""
		}
	}
	for _, claim := range vendorClaims() {
		if claim.osID == osID && (claim.major == "" || claim.major == major) &&
			claim.vendor == p.Vendor && claim.keyID == p.ClaimedKeyID {
			return "package_candidate"
		}
	}
	return ""
}
