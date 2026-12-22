package java

import (
	"os"
	"strings"
	"testing"
)

func TestVerifiedManifest(t *testing.T) {
	for _, tc := range []struct {
		group, name, ver, header string
	}{
		{"org.springframework", "spring-beans", "6.2.1", "Implementation-Title: spring-beans"},
		{"org.springframework.boot", "spring-boot", "3.4.1", "Automatic-Module-Name: spring.boot"},
		{"org.apache.tomcat.embed", "tomcat-embed-core", "10.1.34", "Bundle-SymbolicName: org.apache.tomcat-embed-core"},
		{"org.apache.tomcat.embed", "tomcat-embed-el", "10.1.35", "Bundle-SymbolicName: org.apache.tomcat-embed-jasper-el"},
		{"io.micrometer", "micrometer-observation", "1.14.2", "Automatic-Module-Name: micrometer.obser\r\n vation"},
	} {
		h := tc.header + "\r\nImplementation-Version: " + tc.ver + "\r\n"
		name := "lib/" + tc.name + "-" + tc.ver + ".jar"
		got := run(t, pack(t, name, pack(t, mf, h)), false)
		if got.Status != "read" || len(got.Components) != 1 || got.Components[0].Purl != "pkg:maven/"+tc.group+"/"+tc.name+"@"+tc.ver {
			t.Fatal("missing coordinate", tc.name)
		}
		for _, bad := range []struct{ file, header string }{
			{name, "Implementation-Version: " + tc.ver},
			{"lib/other-1.0.jar", h},
			{name, strings.Replace(h, tc.ver, "9.9", 1)},
			{name, h + "Main-Class: com.qzmark.Main"},
			{name, h + "implementation-version: 1.0"},
			{name, h + "Bundle-Version: 9.9"},
			{name, "Manifest-Version: 1.0\n\n" + h},
			{name, h + "Automatic-Module-Name: com.qzmark"},
		} {
			r := run(t, pack(t, bad.file, pack(t, mf, bad.header)), false)
			if r.Status == "read" || r.Skipped == 0 || len(r.Components) > 0 && r.Components[0].Purl != "" {
				t.Fatal("unproved coordinate", tc.name)
			}
		}
		r := run(t, pack(t, name, pack(t, mf, h, pomName, pomData)), false)
		if len(r.Components) != 1 || r.Components[0].Name != "log4j-core" {
			t.Fatal("manifest overrides POM")
		}
	}
}

// Exercise the actual dependencies produced by testdata/samples.py.
func TestBuiltApplications(t *testing.T) {
	for _, tc := range []struct {
		file string
		want int
	}{{"boot.jar", 32}, {"tomcat.war", 0}} {
		t.Run(tc.file, func(t *testing.T) {
			data, err := os.ReadFile("../../../.cache/j2-" + tc.file)
			if os.IsNotExist(err) {
				t.Skip("no local probe")
			}
			if err != nil {
				t.Fatal(err)
			}
			v := &fixture{dirs: map[string][]string{"/app": {tc.file}}, files: map[string]string{"/app/" + tc.file: string(data)}}
			for _, hidden := range []bool{false, true} {
				in := input(v, hidden)
				in.Application = "/app"
				got := read(in)
				private := 0
				for _, c := range got.Components {
					if c.Name == "private" {
						private++
					} else if c.Purl == "" {
						t.Error("unmatched hint")
					}
				}
				t.Logf("hidden=%t status=%s skipped=%d components=%d private=%d", hidden, got.Status, got.Skipped, len(got.Components), private)
				if hidden {
					bait(t, got)
				}
				if got.Status != "read" || len(got.Components) == 0 || tc.want != 0 && len(got.Components) != tc.want || hidden != (private > 0) {
					t.Error("incomplete sample")
				}
			}
		})
	}
}

func TestReactiveStreams(t *testing.T) {
	for ver, symbol := range map[string]string{"1.0.3": "org.reactivestreams.reactive-streams", "1.0.4": "reactive-streams"} {
		h := []byte("Automatic-Module-Name: org.reactivestreams\nBundle-SymbolicName: " + symbol + "\nBundle-Version: " + ver)
		filename := "reactive-streams-" + ver + ".jar"
		name, group, got := manifest(filename, h)
		if name != "reactive-streams" || group != "org.reactivestreams" || got != ver {
			t.Fatal("canonical library")
		}
		if _, group, _ := manifest("org.reactivestreams."+filename, h); group != "" {
			t.Fatal("renamed Quarkus library")
		}
	}
}
