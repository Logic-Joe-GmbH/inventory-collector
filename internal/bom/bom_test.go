package bom

import (
	"strings"
	"testing"
)

func TestPurl(t *testing.T) {
	for want, got := range map[string]string{
		"pkg:deb/ubuntu/libssl3t64@3.0.13-0ubuntu3.4?arch=amd64&distro=ubuntu-24.04&upstream=openssl": Purl("deb", "ubuntu", "libssl3t64", "3.0.13-0ubuntu3.4",
			map[string]string{"upstream": "openssl", "distro": "ubuntu-24.04", "arch": "amd64"}),
		"pkg:deb/ubuntu/libc6@2.39-0ubuntu8.3?upstream=glibc%402.38": Purl("deb", "ubuntu", "libc6", "2.39-0ubuntu8.3", map[string]string{"upstream": "glibc@2.38", "distro": ""}),
		"pkg:deb/ubuntu/vim-common@2:9.1.0016-1ubuntu7.5":            Purl("deb", "ubuntu", "vim-common", "2:9.1.0016-1ubuntu7.5", nil),
		"pkg:deb/ubuntu/php8.3-cli@8.3.14-1+ubuntu24.04.1":           Purl("deb", "ubuntu", "php8.3-cli", "8.3.14-1+ubuntu24.04.1", nil),
		"pkg:npm/%40acme/ui@1.3.2":                                   NpmPurl("@acme/ui", "1.3.2"),
		"pkg:npm/lodash@4.17.20":                                     NpmPurl("lodash", "4.17.20"),
		"pkg:composer/symfony/http-kernel@5.4.19":                    Purl("composer", "symfony", "http-kernel", "5.4.19", nil),
	} {
		if got != want {
			t.Errorf("got %s, expected %s", got, want)
		}
	}
}

func TestTextAndUsable(t *testing.T) {
	if got := Text(" a\x00b c\x1b[31m\xff "); got != "abc[31m" {
		t.Errorf("Text: %q", got)
	}
	if Usable("", 10) || Usable("abcdef", 5) || Usable("a\nb", 10) || !Usable("symfony/http-kernel", 1024) {
		t.Error("Usable")
	}
}

func TestEncodeIsStableAndPlain(t *testing.T) {
	document := New()
	document.Components = []Component{
		{Type: "library", BOMRef: "b", Name: "<b> & co", Version: "1"},
		{Type: "application", BOMRef: "a", Name: "a", Properties: []Property{{Name: "z", Value: "1"}, {Name: "a", Value: "2"}},
			Components: []Component{{Type: "library", BOMRef: "a/2", Name: "2"}, {Type: "library", BOMRef: "a/1", Name: "1"}}},
	}
	SortComponents(document.Components)
	first, err := Encode(document)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"lifecycles":[{"phase":"operations"}]},` +
		`"components":[{"type":"application","bom-ref":"a","name":"a","properties":[{"name":"a","value":"2"},{"name":"z","value":"1"}],` +
		`"components":[{"type":"library","bom-ref":"a/1","name":"1"},{"type":"library","bom-ref":"a/2","name":"2"}]},` +
		`{"type":"library","bom-ref":"b","name":"<b> & co","version":"1"}]}`
	if string(first) != want {
		t.Errorf("got\n%s\nexpected\n%s", first, want)
	}
	second, _ := Encode(document)
	if Checksum(first) != Checksum(second) || len(Checksum(first)) != 64 || strings.ToLower(Checksum(first)) != Checksum(first) {
		t.Error("the checksum is not stable")
	}
	if Count(document.Components) != 4 {
		t.Errorf("Count: %d", Count(document.Components))
	}
	// An empty host still has a list, not null.
	empty, _ := Encode(New())
	if !strings.Contains(string(empty), `"components":[]`) {
		t.Errorf("empty document: %s", empty)
	}
}
