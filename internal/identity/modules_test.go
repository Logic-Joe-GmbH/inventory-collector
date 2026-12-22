package identity

import "testing"

func TestModuleList(t *testing.T) {
	list := moduleList{"forge.invalid/synth/exact": true, "forge.invalid/synth/public/": true}
	for _, module := range []string{"forge.invalid/synth/exact"} {
		if !list.allows(module) {
			t.Error("approved module rejected")
		}
	}
	for _, module := range []string{"forge.invalid/synth/exact/qzmark", "forge.invalid/synth/exactly", "forge.invalid/synth/public",
		"forge.invalid/synth/public/", "forge.invalid/synth/public/cli", "forge.invalid/synth/public/lib/v2",
		"forge.invalid/synth/publicity/qzmark", "forge.invalid/synth/public/../qzmark"} {
		if list.allows(module) {
			t.Error("unapproved module matched")
		}
	}
	if !publicModules.allows("golang.org/x/net") || publicModules.allows("golang.org/x/qzmark") ||
		publicModules.allows("golang.org/x/net/qzmark") || publicModules.allows("stdlib") {
		t.Fatal("index must not authorize subpaths or reserved names")
	}
}
