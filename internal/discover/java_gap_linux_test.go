package discover

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
)

// Use the regular guarded application reader, including the registry's
// final verdict. Only this fixture's application enters the generation.
func TestJavaGapRegistry(t *testing.T) {
	dir := t.TempDir()
	put := func(file, data string) {
		t.Helper()
		p := path.Join(dir, file)
		if os.MkdirAll(path.Dir(p), 0700) != nil || os.WriteFile(p, []byte(data), 0600) != nil {
			t.Fatal("fixture")
		}
	}
	const missing = "lib/main/org.reactivestreams.reactive-streams-1.0.4.jar"
	put("quarkus-run.jar", javaJar(t, javaManifest, "Main-Class: io.quarkus.bootstrap.runner.QuarkusEntryPoint\nClass-Path: lib/boot/start.jar\n"))
	put("lib/boot/start.jar", javaLibrary(t, "start"))
	put("app/example.jar", javaLibrary(t, "example"))
	for i := range 102 {
		name := fmt.Sprintf("module-%03d", i)
		put("lib/main/"+name+".jar", javaLibrary(t, name))
	}
	put("lib/main/selected.jar", javaLibrary(t, "quarkus-core"))
	put("lib/main/extra.jar", javaJar(t, "META-INF/maven/io.quarkus/quarkus-rest/pom.properties",
		"groupId=io.quarkus\nartifactId=quarkus-rest\nversion=3.17.6\n"))
	put(missing, javaJar(t, javaManifest, javaBundle))
	place := readers.Place{Slot: identity.Host, LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" },
		Applications: []readers.Application{{Key: "sample", Dir: dir}}}
	for _, hidden := range []bool{false, true} {
		cfg := &config.Config{Collect: []string{"runtimes"}, NoNames: hidden}
		names, err := cfg.Names(bytes.Repeat([]byte{1}, 32), nil)
		if err != nil {
			t.Fatal(err)
		}
		reg, err := readers.New(cfg, names, readers.NewBudget())
		if err != nil {
			t.Fatal(err)
		}
		var app readers.Target
		for _, row := range reg.Run(t.Context(), place) {
			if row.ID == "java_archives:sample" {
				app = row
			}
		}
		if app.Status != "partial" || app.Skipped != 1 || len(app.Components) != 106 {
			t.Fatal("registry lost the original gap or its neighbors")
		}
		got := decodeJava(t, cfg, names, place, app)
		key, _ := names.Instance("java", identity.Host, path.Join(dir, missing))
		full, gaps := 0, 0
		for _, row := range got.Targets {
			switch {
			case row.ID == "java_archives:"+string(key) && row.Status == "partial" && row.Skipped == 1:
				gaps++
			case row.Status == "read" && row.Skipped == 0:
				full++
			default:
				t.Fatal("unexpected target")
			}
		}
		extra, _ := names.Instance("java", identity.Host, path.Join(dir, "lib/main/extra.jar"))
		rest := false
		for _, c := range got.Document.Components {
			if c.Purl == "pkg:maven/io.quarkus/quarkus-rest@3.17.6" {
				rest = c.BOMRef == "java_archives:"+string(extra)+"/io.quarkus/quarkus-rest@3.17.6"
			}
		}
		if !rest || full != 106 || gaps != 1 || len(got.Document.Components) != 106 {
			t.Fatal("incomplete host split", full, gaps)
		}
	}
}
