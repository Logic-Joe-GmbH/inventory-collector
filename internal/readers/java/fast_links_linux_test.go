package java_test

import (
	"bytes"
	"os"
	"path"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

func linkJar(t *testing.T, dir, file, target string) {
	t.Helper()
	name := path.Join(dir, file)
	if err := os.MkdirAll(path.Dir(name), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
}

func TestLinkedFastJar(t *testing.T) {
	boot := gav{"io.quarkus", "quarkus-bootstrap-runner", "3.17.6"}
	rest := gav{"io.quarkus", "quarkus-rest", "3.17.6"}
	app := gav{"io.quarkus", "qzmark-app", "1.0"}
	neighbor := gav{"io.quarkus", "qzmark-neighbor", "2.0"}
	for _, real := range []string{"real-run.jar", "a-run.jar"} {
		t.Run(real, func(t *testing.T) {
			dir := t.TempDir()
			writeJar(t, dir, "neighbor.jar", "", neighbor)
			writeJar(t, dir, real, runnerManifest)
			linkJar(t, dir, "quarkus-run.jar", real)
			linkJar(t, dir, "third.jar", "quarkus-run.jar")

			writeJar(t, dir, "lib/boot/runner.jar", "", boot)
			linkJar(t, dir, "lib/boot/io.quarkus.quarkus-bootstrap-runner-3.17.6.jar", "runner.jar")
			writeJar(t, dir, "lib/main/rest.jar", "", rest)
			linkJar(t, dir, "lib/main/alias.jar", "rest.jar")
			linkJar(t, dir, "lib/boot/another.jar", "../main/alias.jar")
			writeJar(t, dir, "app/own.jar", "", app)
			linkJar(t, dir, "app/first.jar", "own.jar")
			linkJar(t, dir, "app/second.jar", "first.jar")

			for _, hidden := range []bool{false, true} {
				got := scanApplication(t, dir, hidden)
				if got.Status != "read" || got.Skipped != 0 {
					t.Fatal("valid aliases lost coverage")
				}
				want := []gav{boot, rest}
				if !hidden {
					want = append(want, app, neighbor)
				}
				checkPackages(t, got, hidden, 4, want...)
				// Changing the first alias must not change the resolved identity.
				policy, err := identity.New(bytes.Repeat([]byte{7}, 32), identity.Options{NoNames: hidden})
				if err != nil {
					t.Fatal(err)
				}
				keys := map[string]bool{}
				for _, file := range []string{"neighbor.jar", "lib/boot/runner.jar", "lib/main/rest.jar", "app/own.jar"} {
					key, err := policy.Instance("java", identity.Host, path.Join(dir, file))
					if err != nil {
						t.Fatal(err)
					}
					keys[string(key)] = true
				}
				for _, c := range got.Components {
					delete(keys, c.Properties[0].Value)
				}
				if len(keys) != 0 {
					t.Fatal("alias changed instance key")
				}
			}
		})
	}
}

func TestFastJarRoleMismatch(t *testing.T) {
	boot := gav{"io.quarkus", "quarkus-bootstrap-runner", "3.17.6"}
	rest := gav{"io.quarkus", "quarkus-rest", "3.17.6"}
	app := gav{"io.quarkus", "qzmark-app", "1.0"}
	neighbor := gav{"io.quarkus", "qzmark-neighbor", "2.0"}
	outside := t.TempDir()
	writeJar(t, outside, "outside.jar", "", gav{"io.quarkus", "qzmark-outside", "1.0"})
	for _, tc := range []struct{ file, target string }{
		{"lib/main/cross.jar", "../../app/own.jar"},
		{"app/cross.jar", "../lib/main/rest.jar"}, // already inspected
		{"lib/main/escape.jar", outside + "/outside.jar"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			dir := t.TempDir()
			writeJar(t, dir, "quarkus-run.jar", runnerManifest)
			writeJar(t, dir, "neighbor.jar", "", neighbor)
			writeJar(t, dir, "lib/boot/io.quarkus.quarkus-bootstrap-runner-3.17.6.jar", "", boot)
			writeJar(t, dir, "lib/main/rest.jar", "", rest)
			writeJar(t, dir, "app/own.jar", "", app)
			linkJar(t, dir, tc.file, tc.target)
			for _, hidden := range []bool{false, true} {
				got := scanApplication(t, dir, hidden)
				if got.Status != "partial" || got.Skipped != 1 {
					t.Fatal("role change or foreign link not isolated")
				}
				want := []gav{boot, rest}
				if !hidden {
					want = append(want, app, neighbor)
				}
				checkPackages(t, got, hidden, 4, want...)
			}
		})
	}
}

func TestLauncherRoleMismatch(t *testing.T) {
	dir := t.TempDir()
	neighbor := gav{"io.quarkus", "qzmark-neighbor", "2.0"}
	war := gav{"io.quarkus", "qzmark-war", "1.0"}
	writeJar(t, dir, "neighbor.jar", "", neighbor)
	writeJar(t, dir, "other.war", runnerManifest, war)
	linkJar(t, dir, "quarkus-run.jar", "other.war")
	writeJar(t, dir, "lib/main/trap.jar", "", gav{"io.quarkus", "qzmark-trap", "3.0"})
	for _, hidden := range []bool{false, true} {
		got := scanApplication(t, dir, hidden)
		if got.Status != "partial" || got.Skipped != 1 {
			t.Fatal("launcher role mismatch rejected entire view or opened layout")
		}
		want := []gav{neighbor, war}
		if hidden {
			want = nil
		}
		checkPackages(t, got, hidden, 2, want...)
	}
}

func TestJavaViewFailure(t *testing.T) {
	// The application root itself is not a derived file. A rejected
	// primary directory must still invalidate the whole view.
	outside := t.TempDir()
	writeJar(t, outside, "trap.jar", "", gav{"io.quarkus", "qzmark-outside", "1.0"})
	dir := t.TempDir()
	linkJar(t, dir, "unverified", outside)
	for _, hidden := range []bool{false, true} {
		got := scanApplication(t, dir+"/unverified", hidden)
		if got.Status != "unreadable" || len(got.Components) != 0 {
			t.Fatal("failed view accepted")
		}
	}
}
