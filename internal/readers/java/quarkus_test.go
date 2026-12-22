package java

import (
	"slices"
	"testing"
)

func TestLauncherRequired(t *testing.T) {
	const entry = "Main-Class: io.quarkus.bootstrap.runner.QuarkusEntryPoint\n"
	for _, tc := range []struct {
		dir, jar string
		fail     bool
	}{
		{"/app", "broken", false},
		{"/app", pack(t, mf, entry+entry), false},
		{"/app", pack(t, mf, "Manifest-Version: 1.0\n\n"+entry), false},
		{"/app", pack(t, mf, entry), true},
		{home + "/service", pack(t, mf, entry), false},
		{"/root/service", pack(t, mf, entry), false},
	} {
		file := tc.dir + "/quarkus-run.jar"
		v := &fixture{dirs: map[string][]string{tc.dir: {"quarkus-run.jar"}},
			files: map[string]string{file: tc.jar}, fail: tc.fail}
		in := input(v, true)
		in.Application = tc.dir
		got := Slot().Read(in)
		if got.Status == "read" || got.Skipped == 0 || !slices.Equal(v.opens, []string{tc.dir, file}) {
			t.Fatal("opened layout without a verified launcher or allowed root")
		}
	}
}

func TestFastJarDoesNotFollowClassPath(t *testing.T) {
	const entry = "Main-Class: io.quarkus.bootstrap.runner.QuarkusEntryPoint\nClass-Path: lib/boot/../../outside.jar /home/qzmark/secret.jar\n"
	v := &fixture{dirs: map[string][]string{
		"/app":          {"quarkus-run.jar"},
		"/app/lib/boot": {"a.jar"},
		"/app/lib/main": {"missing.jar"},
		"/app/app":      {"a.jar"},
	}, files: map[string]string{
		"/app/quarkus-run.jar": pack(t, mf, entry),
		"/app/lib/boot/a.jar":  pack(t, pomName, pomData),
		"/app/app/a.jar":       pack(t, pomName, pomData),
	}}
	in := input(v, true)
	in.Application = "/app"
	got := Slot().Read(in)
	want := []string{"/app", "/app/quarkus-run.jar", "/app/lib/boot", "/app/lib/boot/a.jar",
		"/app/lib/main", "/app/lib/main/missing.jar", "/app/app", "/app/app/a.jar"}
	if got.Status != "partial" || got.Skipped != 3 || len(got.Components) != 2 || !slices.Equal(v.opens, want) {
		t.Fatal("class path triggered an open or a listed file disappeared silently")
	}
	bait(t, got)
}
