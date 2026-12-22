package java

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPrivateMaven(t *testing.T) {
	demo := func(group, name string) string {
		return "groupId=" + group + "\nartifactId=" + name + "\nversion=1.2.3\n"
	}
	data := pack(t,
		pomName, pomData,
		"META-INF/maven/com.qzmarkcorp/shop/pom.properties", demo("com.qzmarkcorp", "qzmark-shop"),
		"lib/internal.jar", pack(t, pomName, demo("org.apache.logging.log4j.qzmark", "qzmark-engine")),
		"lib/private.jar", pack(t, pomName, demo("com.qzmarkcorp", "qzmark-lib")),
		"lib/public.jar", pack(t, pomName, pomData),
		"lib/hint.jar", pack(t, mf, "Implementation-Title: qzmark\nImplementation-Version: 1.2.3\n"))
	for _, hidden := range []bool{false, true} {
		v := &fixture{dirs: map[string][]string{"/app": {"app.jar"}}, files: map[string]string{"/app/app.jar": data}}
		in := input(v, hidden)
		in.Application = "/app"
		got := read(in)
		if got.Status != "partial" || got.Reason != "identity_unknown" || got.Skipped != 2 || len(got.Components) != 6 {
			t.Fatal("lost components")
		}
		raw, err := json.Marshal(got)
		if err != nil || strings.Contains(string(raw), "qzmark") == hidden {
			t.Fatal("unexpected visibility")
		}
		seen := map[string]bool{}
		public, _ := in.Names.Instance("java", in.Slot, "/app/app.jar", "lib/public.jar")
		hint, _ := in.Names.Instance("java", in.Slot, "/app/app.jar", "lib/hint.jar")
		for _, c := range got.Components {
			if seen[c.BOMRef] || c.Version == "" {
				t.Fatal("missing or duplicate identity")
			}
			seen[c.BOMRef] = true
			key := c.Properties[0].Value
			if hidden && key != string(public) {
				if c.Name != "private" || c.Group != "" || c.Purl != "" || strings.Contains(c.BOMRef, "log4j") {
					t.Fatal("private coordinate")
				}
			} else if key != string(hint) && c.Purl != "pkg:maven/"+c.Group+"/"+c.Name+"@"+c.Version {
				t.Fatal("missing PURL")
			}
		}
	}
}
