package discover

import (
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func TestRPMVendorOutput(t *testing.T) {
	accepts := func(eco, label string) bool {
		url := "pkg:" + eco + "/sample@1-2?arch=noarch"
		c := bom.Component{Type: "library", Name: "sample", Version: "1-2", Purl: url, BOMRef: url,
			Properties: []bom.Property{{Name: "secmon:rpm-vendor", Value: label}}}
		return databaseComponent(c, "packages:"+eco)
	}
	for _, label := range []string{"AlmaLinux", "Rocky", "Rocky Enterprise Software Foundation", "Red Hat, Inc.", "Fedora Project"} {
		if !accepts("rpm", label) || accepts("apk", label) {
			t.Fatal("incorrect vendor scope")
		}
	}
	for _, label := range []string{"BAIT_VENDOR", "almalinux", "Rocky ", "Rocky Linux", "Rocky Enterprise Software Foundation extra"} {
		if accepts("rpm", label) {
			t.Fatal("unexpected vendor accepted")
		}
	}
}

func TestHostDatabaseAndExactOffers(t *testing.T) {
	cfg := &config.Config{}
	l, inv, o := assemble(nil, &Result{Containers: ContainersAbsent}, cfg, Stamp{})
	aptURL := "pkg:deb/debian/sample@1?arch=amd64&distro=debian-13&upstream=sample"
	row := func(id, url, version string) readers.Target {
		c := bom.Component{BOMRef: url, Purl: url, Name: "sample", Type: "library", Version: version, Properties: []bom.Property{{Name: "secmon:package-origin", Value: "unknown"}}}
		return readers.Target{Slot: identity.Host, Kind: "package_database", ID: id, Status: "read", Components: []bom.Component{c}}
	}
	deb := row("packages", aptURL, "1")
	deb.Candidates = "read"
	deb.Sources = []contract.Source{{Origin: "Debian", Suite: "stable-security", Pocket: "security", Date: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}}
	deb.Components[0].Properties = append(deb.Components[0].Properties, bom.Property{Name: "secmon:candidate-result", Value: "newer"}, bom.Property{Name: "secmon:candidate-version", Value: "2"}, bom.Property{Name: "secmon:candidate-pocket", Value: "security"})
	apk := row("packages:apk", "pkg:apk/alpine/sample@1-r0?arch=x86_64&distro=alpine-3.22", "1-r0")
	rpm := row("packages:rpm", "pkg:rpm/almalinux/sample@1:1%5E1-1?arch=x86_64&distro=almalinux-9", "1:1^1-1")
	if retry, err := attachReaders(&l, &inv, []readers.Target{deb, apk, rpm}, testPolicy(), readers.Place{Slot: identity.Host}); err != nil || retry {
		t.Fatal(err)
	}
	if err := pack(&inv, nil); err != nil {
		t.Fatal(err)
	}
	found, err := validate(cfg, l, inv, o)
	if err != nil || len(found.Targets) != 2 || len(found.Document.Components) != 2 {
		t.Fatal("host projection", err)
	}
	for _, url := range []string{aptURL, aptURL + "-other"} {
		doc := bom.New()
		doc.Components = []bom.Component{{Type: "library", Purl: url, BOMRef: url, Name: "sample", Version: "1"}}
		targets := []detect.Target{{Kind: "package_database", ID: "packages", Status: "read"}}
		unmatched := found.ApplyPackageOffers(doc, targets)
		if len(doc.Components) != 1 || len(targets) != 1 || targets[0].Candidates != "read" {
			t.Fatal("duplicate database")
		}
		if url == aptURL && (len(doc.Components[0].Properties) != 3 || unmatched != 0) || url != aptURL && (len(doc.Components[0].Properties) != 0 || unmatched != 1) {
			t.Fatal("wrong package match")
		}
	}
	inv.Targets[0].Sources[0].Origin = "private.invalid"
	if _, err := validate(cfg, l, inv, o); err == nil {
		t.Fatal("foreign origin accepted")
	}
	inv.Targets[0].Sources[0].Origin = "Debian"
	inv.Components[0].Properties[1].Value = "0"
	if _, err := validate(cfg, l, inv, o); err == nil {
		t.Fatal("older offer accepted")
	}
}
