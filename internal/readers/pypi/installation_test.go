package pypi

import (
	"strings"
	"testing"
)

func TestPoetryEscapesAndFollowingPackages(t *testing.T) {
	lock := `[[package]]
name = "first"
version = "1.0"
markers = "sys_platform == \"win32\""
description = "BAIT \\ \" [[package]] \u00E9 \U0001F600"
files = [{file = "BAIT\".whl", hash = 'a\b'}]
groups = ["dev"]
[[package]]
name = "second"
version = "2.0"
groups = ["dev", "main"]
[metadata]
lock-version = "2.1"
`
	v := &view{files: map[string]string{"/app/poetry.lock": lock}}
	r := Slot().Read(input(t, v, false))
	clean(t, r)
	if r.Status != "read" || len(r.Components) != 2 {
		t.Fatalf("escaped marker lost a package: %s (%d)", r.Status, len(r.Components))
	}
	for _, c := range r.Components {
		if (c.Name == "first") != (c.Scope == "excluded") {
			t.Error("development only for exclusive dev evidence")
		}
	}
	for _, bad := range []string{`"BAIT\q"`, `"BAIT\x41"`, `"BAIT\uD800"`, `"BAIT\u002Fpath"`, `"BAIT\n"`, `"BAIT\"`} {
		data := strings.Replace(lock, `"first"`, bad, 1)
		b := Parse(sample("", data), meter{}, "poetry.lock")
		if b.Status != "partial" {
			t.Error("invalid name or escape accepted")
		}
	}
}

func TestEmptyTOML(t *testing.T) {
	for _, name := range []string{"uv.lock", "poetry.lock"} {
		for _, data := range []string{"", "# comment\n", "[metadata]\nlock-version = '2.1'\n"} {
			b := Parse(sample("", data), meter{}, name)
			if b.Status != "partial" || b.Skipped == 0 || len(b.Entries) != 0 {
				t.Fatal("empty TOML is not evidence")
			}
		}
	}
}

func TestUVProjectAndDevelopment(t *testing.T) {
	lock := `version = 1
revision = 5
[[package]]
name = "BAIT"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "shared" }]
[package.dev-dependencies]
dev = [
    { name = "test-runner" },
    { name = "shared" },
]
[[package]]
name = "test-runner"
version = "2.0"
dependencies = [{ name = "test-plugin" }]
[[package]]
name = "test-plugin"
version = "1.0"
dependencies = [{ name = "test-runner" }]
[[package]]
name = "shared"
version = "1.0"
[[package]]
name = "unknown"
version = "1.0"
`
	for _, source := range []string{"virtual", "editable"} {
		v := &view{files: map[string]string{"/app/uv.lock": strings.Replace(lock, "virtual", source, 1)}}
		r := read(input(t, v, false))
		clean(t, r)
		if r.Status != "read" || len(r.Components) != 4 {
			t.Fatal("unexpected project or missing dependency", r.Status, len(r.Components))
		}
		for _, c := range r.Components {
			if strings.HasPrefix(c.Name, "test-") != (c.Scope == "excluded") {
				t.Error("uv dependency scope", c.Name)
			}
		}
	}
}

func TestPipfileAndPublicNames(t *testing.T) {
	lock := `{"_meta":{"pipfile-spec":6},"develop":{"Django__Filter":{"version":"==1.0"},"Requests":{"version":"==2.0"}},"default":{"requests":{"version":"==2.0"},"django-filter-BAIT":{"version":"==3.0"}}}`
	r := read(input(t, &view{files: map[string]string{"/app/Pipfile.lock": lock}}, true))
	clean(t, r)
	if r.Status != "read" || len(r.Components) != 3 {
		t.Fatal("duplicate runtime dependency")
	}
	for _, c := range r.Components {
		switch c.Version {
		case "1.0":
			if c.Scope != "excluded" || c.Purl != "pkg:pypi/django-filter@1.0" {
				t.Error("missing listed dev package")
			}
		case "2.0":
			if c.Name != "requests" || c.Scope != "" {
				t.Error("runtime lost")
			}
		case "3.0":
			if c.Name != "private" || c.Purl != "" {
				t.Error("unlisted package disclosed")
			}
		default:
			t.Error("version lost")
		}
	}
}

const lib = "/app/.venv/lib"
const site = lib + "/python3.12/site-packages"
const hard = site + "/hard.dist-info/METADATA"

func TestMetadataHardLink(t *testing.T) {
	f := sample(hard, metadata)
	f.links = 2
	b := Parse(f, meter{}, "METADATA")
	if b.Status != "partial" || b.Skipped != 1 || len(b.Entries) != 0 || int64(f.Len()) != f.size {
		t.Fatal("hard link read or failed entire target")
	}
	for _, viaOpen := range []bool{false, true} {
		v := &view{dirs: map[string][]string{lib: {"python3.12"}, site: {"hard.dist-info", "other.dist-info"}},
			files: map[string]string{hard: metadata, site + "/other.dist-info/METADATA": "Name: other\nVersion: 1.0\n", "/app/uv.lock": uv}}
		if viaOpen {
			v.hard = hard
		} else {
			v.linkCount = hard
		}
		r := read(input(t, v, false))
		clean(t, r)
		if r.Status != "partial" || r.Skipped != 1 || len(r.Components) != 2 {
			t.Fatal("hard link discarded unrelated packages", r.Status, len(r.Components))
		}
	}
}

func TestMultipleSourcesAndVersions(t *testing.T) {
	v := &view{dirs: map[string][]string{"/app": {"requirements.txt"}, lib: {"python3.12"}, site: {"sample.dist-info"}},
		files: map[string]string{"/app/requirements.txt": pin, "/app/uv.lock": uv, site + "/sample.dist-info/METADATA": metadata}}
	r := read(input(t, v, false))
	if r.Status != "read" || len(r.Components) != 1 {
		t.Fatal("three sources for one installation")
	}
	before := r.Components[0].BOMRef
	v.files["/app/requirements.txt"] = "demo-pkg-bait==3.0"
	r = read(input(t, v, false))
	if r.Status != "partial" || len(r.Components) != 2 || r.Skipped == 0 {
		t.Fatal("conflicting release discarded")
	}
	for _, file := range []string{"/app/uv.lock", site + "/sample.dist-info/METADATA"} {
		v.files[file] = strings.ReplaceAll(v.files[file], "1.0rc1+Local.2", "3.0")
	}
	r = read(input(t, v, false))
	if r.Status != "read" || len(r.Components) != 1 || r.Components[0].BOMRef != before {
		t.Fatal("identity changed on update")
	}
	v.alias = "/app/uv.lock"
	if read(input(t, v, false)).Status != "unreadable" {
		t.Error("fixed source link accepted")
	}
}
