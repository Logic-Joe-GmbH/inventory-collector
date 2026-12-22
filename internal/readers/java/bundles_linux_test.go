package java_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
)

type gav struct{ group, artifact, version string }

func (p gav) url() string {
	return "pkg:maven/" + p.group + "/" + p.artifact + "@" + p.version
}

func writeJar(t *testing.T, dir, file, manifest string, poms ...gav) {
	t.Helper()
	var data bytes.Buffer
	w := zip.NewWriter(&data)
	if manifest != "" {
		add(t, w, "META-INF/MANIFEST.MF", []byte(manifest))
	}
	for _, p := range poms {
		add(t, w, "META-INF/maven/"+p.group+"/"+p.artifact+"/pom.properties",
			[]byte("groupId="+p.group+"\nartifactId="+p.artifact+"\nversion="+p.version+"\n"))
	}
	if w.Close() != nil || os.MkdirAll(path.Join(dir, path.Dir(file)), 0755) != nil ||
		os.WriteFile(path.Join(dir, file), data.Bytes(), 0600) != nil {
		t.Fatal("fixture")
	}
}

func scanApplication(t *testing.T, dir string, hidden bool) readers.Target {
	t.Helper()
	cfg := config.Config{Collect: []string{"runtimes"}, NoNames: hidden}
	policy, err := cfg.Names(bytes.Repeat([]byte{7}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	b := readers.NewBudget()
	r, err := readers.New(&cfg, policy, b)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range r.Run(t.Context(), applications(dir, 1)) {
		if target.ID == "java_archives:sample0" {
			t.Logf("hidden=%t status=%s reason=%s skipped=%d components=%d bytes=%d opens=%d",
				hidden, target.Status, target.Reason, target.Skipped, len(target.Components), b.Usage().Bytes, b.Usage().Opens)
			return target
		}
	}
	t.Fatal("no application target")
	return readers.Target{}
}

func checkPackages(t *testing.T, got readers.Target, hidden bool, count int, public ...gav) {
	t.Helper()
	if len(got.Components) != count {
		t.Fatalf("got %d packages, want %d", len(got.Components), count)
	}
	raw, err := json.Marshal(got)
	if err != nil || hidden && bytes.Contains(raw, []byte("qzmark")) {
		t.Fatal("application name escaped")
	}
	want := map[string]bool{}
	for _, p := range public {
		want[p.url()] = true
	}
	seen := map[string]bool{}
	for _, c := range got.Components {
		if c.Version == "" || c.BOMRef == "" || seen[c.BOMRef] {
			t.Fatal("missing or duplicate identity")
		}
		seen[c.BOMRef] = true
		if c.Name == "private" {
			if c.Group != "" || c.Purl != "" || !strings.HasSuffix(c.BOMRef, "@"+c.Version) {
				t.Fatal("private package exposed")
			}
			continue
		}
		if !want[c.Purl] || c.Purl != (gav{c.Group, c.Name, c.Version}).url() {
			t.Fatal("unexpected public identity")
		}
		delete(want, c.Purl)
	}
	if len(want) != 0 {
		t.Fatalf("missing public coordinates: %d", len(want))
	}
}

// Reproduce the verified Quarkus runner and Maven Shade layouts from their
// build coordinates. A listed application group must still stay private.
func TestBundledLibraries(t *testing.T) {
	rest := gav{"io.quarkus", "quarkus-rest", "3.17.6"}
	netty := gav{"io.netty", "netty-codec", "4.1.115.Final"}
	text := gav{"org.apache.commons", "commons-text", "1.9"}
	jackson := gav{"com.fasterxml.jackson.core", "jackson-databind", "2.9.10.1"}
	app := gav{"com.qzmarkcorp", "qzmark-tool", "3.0.0"}
	runner := gav{"com.qzmarkcorp", "qzmark-quarkus", "1.0.0"}
	listed := gav{"io.quarkus", "qzmark-tool", "3.0.0"}
	internal := gav{"io.quarkus.qzmark", "qzmark-addon", "1.0.0"}
	for _, tc := range []struct {
		file      string
		all, libs []gav
		ambiguous bool
	}{
		{"qzmark-quarkus-1.0.0-runner.jar", []gav{rest, netty, runner}, []gav{rest, netty}, false},
		{"qzmark-tool-3.0.0.jar", []gav{app, text, jackson}, []gav{text, jackson}, false},
		{"qzmark-tool-3.0.0-shaded.jar", []gav{text, listed, jackson}, []gav{text, jackson}, false},
		{"qzmark-tool-3.0.0-all.jar", []gav{internal, text, listed}, []gav{text}, false},
		{"qzmark-tool-3.0.0.jar", []gav{listed, text, app}, nil, true},
		{"qzmark-tool-3.0.0.jar", []gav{app, text, listed}, nil, true},
		{"qzmark-tool-2.0.0.jar", []gav{text, app, jackson}, nil, true},
		{"renamed.jar", []gav{text, app, jackson}, nil, true},
	} {
		t.Run(tc.file, func(t *testing.T) {
			dir := t.TempDir()
			writeJar(t, dir, tc.file, "", tc.all...)
			for _, hidden := range []bool{false, true} {
				got := scanApplication(t, dir, hidden)
				if tc.ambiguous {
					if got.Status != "partial" || got.Skipped != 1 || got.Reason != "identity_unknown" {
						t.Fatal("unresolved owner without gap")
					}
				} else if got.Status != "read" || got.Skipped != 0 || got.Reason != "" {
					t.Fatal("unexpected gap")
				}
				want := tc.all
				if hidden {
					want = tc.libs
				}
				checkPackages(t, got, hidden, len(tc.all), want...)
			}
		})
	}
}
