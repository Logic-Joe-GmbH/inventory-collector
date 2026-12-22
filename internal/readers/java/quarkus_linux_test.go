package java_test

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

const runnerManifest = "Manifest-Version: 1.0\r\n" +
	"Main-Class: io.quarkus.bootstrap.runner.QuarkusEntryPoint\r\n" +
	"Class-Path:  lib/boot/io.quarkus.quarkus-bootstrap-ru\r\n nner-3.17.6.jar\r\n\r\n"

func TestFastJar(t *testing.T) {
	dir := t.TempDir()
	app := gav{"io.quarkus", "qzmark-quarkus", "1.0.0"}
	boot := gav{"io.quarkus", "quarkus-bootstrap-runner", "3.17.6"}
	rest := gav{"io.quarkus", "quarkus-rest", "3.17.6"}
	private := gav{"io.quarkus.qzmark", "qzmark-internal", "2.0"}
	writeJar(t, dir, "quarkus-run.jar", runnerManifest)
	writeJar(t, dir, "app/qzmark-quarkus-1.0.0.jar", "", app)
	writeJar(t, dir, "lib/boot/io.quarkus.quarkus-bootstrap-runner-3.17.6.jar", "", boot)
	writeJar(t, dir, "lib/main/io.quarkus.quarkus-rest-3.17.6.jar", "", rest)
	writeJar(t, dir, "lib/main/private.jar", "", private)
	for _, file := range []string{"lib/extra.jar", "lib/main/deep/extra.jar", "lib/boot/extra.war", "app/extra.ear"} {
		writeJar(t, dir, file, "", gav{"io.quarkus", "qzmark-trap", "1.0"})
	}
	for _, hidden := range []bool{false, true} {
		got := scanApplication(t, dir, hidden)
		if got.Status != "read" || got.Skipped != 0 {
			t.Fatal("incomplete fast-jar")
		}
		want := []gav{boot, rest}
		if !hidden {
			want = append(want, app, private)
		}
		checkPackages(t, got, hidden, 4, want...)
	}

	// A declared archive disappears, but the boot directory is still populated.
	if err := os.Rename(dir+"/lib/boot/io.quarkus.quarkus-bootstrap-runner-3.17.6.jar", dir+"/lib/boot/other.jar"); err != nil {
		t.Fatal(err)
	}
	got := scanApplication(t, dir, true)
	if got.Status != "partial" || got.Skipped != 1 {
		t.Fatal("missing class path entry not counted")
	}
	checkPackages(t, got, true, 4, boot, rest)
}

func TestFastJarCoverage(t *testing.T) {
	dir := t.TempDir()
	app := gav{"com.qzmarkcorp", "qzmark-quarkus", "1.0.0"}
	boot := gav{"io.quarkus", "quarkus-bootstrap-runner", "3.17.6"}
	rest := gav{"io.quarkus", "quarkus-rest", "3.17.6"}
	writeJar(t, dir, "quarkus-run.jar", runnerManifest)
	writeJar(t, dir, "app/qzmark-quarkus-1.0.0.jar", "", app)
	writeJar(t, dir, "lib/boot/io.quarkus.quarkus-bootstrap-runner-3.17.6.jar", "", boot)
	writeJar(t, dir, "lib/main/io.quarkus.quarkus-rest-3.17.6.jar", "", rest)
	// Reproduce the measured cardinality with invented filler, no real binaries.
	for i := range 102 {
		name := "module-" + strconv.Itoa(i)
		writeJar(t, dir, "lib/main/"+name+".jar", "", gav{"com.qzmarkcorp", name, "1.0.0"})
	}
	const missing = "lib/main/org.reactivestreams.reactive-streams-1.0.4.jar"
	writeJar(t, dir, missing, "Bundle-SymbolicName: reactive-streams\nBundle-Version: 1.0.4\n")
	got := scanApplication(t, dir, true)
	if got.Status != "partial" || got.Skipped != 1 {
		t.Fatal("unproven library silently counted")
	}
	checkPackages(t, got, true, 105, boot, rest)

	writeJar(t, dir, missing, strings.Repeat("x", 65537))
	got = scanApplication(t, dir, true)
	if got.Status != "truncated" || got.Skipped == 0 {
		t.Fatal("metadata cap silently ignored")
	}
	checkPackages(t, got, true, 105, boot, rest)
}

func TestFastJarScope(t *testing.T) {
	dir := t.TempDir()
	lib := gav{"io.quarkus", "quarkus-rest", "3.17.6"}
	writeJar(t, dir, "lib/main/sample.jar", "", lib)
	if got := scanApplication(t, dir, true); got.Status != "read" || len(got.Components) != 0 {
		t.Fatal("scanned without launcher")
	}
	writeJar(t, dir, "quarkus-run.jar", "Main-Class: unrelated.Main\n", lib)
	got := scanApplication(t, dir, true)
	if got.Status != "partial" || got.Skipped == 0 {
		t.Fatal("launcher name alone was enough")
	}
	checkPackages(t, got, true, 1)

	outside := t.TempDir()
	writeJar(t, outside, "outside.jar", "", gav{"io.quarkus", "qzmark-outside", "1.0"})
	if err := os.Symlink(outside+"/outside.jar", dir+"/lib/main/link.jar"); err != nil {
		t.Fatal(err)
	}
	writeJar(t, dir, "quarkus-run.jar", runnerManifest)
	got = scanApplication(t, dir, true)
	if got.Status != "partial" || got.Skipped < 3 {
		t.Fatal("missing directories or denied link lost")
	}
	checkPackages(t, got, true, 1, lib)
}
