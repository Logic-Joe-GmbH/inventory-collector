package app

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

// The bait test: an imitated host with marked .env
// files, keys, configuration files, a container list in raw form and marked
// host names. No marker may appear in what print shows.
func TestBaitPrintShowsNoMarker(t *testing.T) {
	host := testhost.Build(t, "https://ingest.example.test")
	run := newInvocation(host, nil, "print")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("print failed with %d: %s", code, run.stderr)
	}
	if !strings.Contains(run.stdout.String(), `"name":"symfony/http-kernel"`) {
		t.Fatalf("the inventory is missing in the output:\n%s", run.stdout)
	}
	assertNoMarker(t, host, "the output of print", run.stdout.Bytes())
	assertNoMarker(t, host, "the messages of print", run.stderr.Bytes())
	for _, name := range []string{"POSTGRES_PASSWORD", "API_KEY", "SECRET=", "Hostname", "internal.example.test", "registry."} {
		if strings.Contains(run.stdout.String(), name) {
			t.Errorf("the output of print contains %q", name)
		}
	}
}

// The collector does not even open the bait: the recording file access shows
// exactly the files named by the configuration and the fixed list.
func TestBaitFilesAreNeverOpened(t *testing.T) {
	host := testhost.Build(t, "https://ingest.example.test")
	run := newInvocation(host, nil, "print")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("print failed with %d: %s", code, run.stderr)
	}
	assertNoBaitOpened(t, host, run.files)

	lists := filepath.Join(host.Root, "var/lib/apt/lists")
	indexes, err := filepath.Glob(filepath.Join(lists, "*_*"))
	if err != nil {
		t.Fatal(err)
	}
	expected := append([]string{
		host.ConfigPath,
		filepath.Join(host.Root, "etc/os-release"), // a link; refused, then the real file is read
		filepath.Join(host.Root, "usr/lib/os-release"),
		filepath.Join(host.Root, "var/lib/dpkg/status"),
		filepath.Join(host.Root, "var/lib/dpkg/updates/0000"), // the journal of dpkg; not tmp.i
		filepath.Join(host.Root, "srv/website/current/composer.lock"),
		filepath.Join(host.Root, "srv/website/current/package-lock.json"),
		filepath.Join(host.Root, "srv/shop-frontend/pnpm-lock.yaml"),
		filepath.Join(host.Root, "opt/tomcat/RELEASE-NOTES"),
		filepath.Join(host.Root, "opt/legacy/VERSION"),
		filepath.Join(host.Root, "opt/licensed/LICENSE-INFO"), // two rules name it
		filepath.Join(host.Root, "opt/licensed/LICENSE-INFO"),
		filepath.Join(host.Root, "var/lib/inventory-collector/containers.tsv"),
		// The state of the host: of /run/reboot-required only whether it is there.
		filepath.Join(host.Root, "run/inventory-collector/osrelease"),
		filepath.Join(host.Root, "run/inventory-collector/kernel-version"),
		filepath.Join(host.Root, "run/reboot-required.pkgs"),
	}, indexes...)
	sort.Strings(expected)
	opened := append([]string(nil), run.files.open...)
	sort.Strings(opened)
	if strings.Join(opened, "\n") != strings.Join(expected, "\n") {
		t.Errorf("opened files differ from the expected ones.\nopened:\n%s\nexpected:\n%s",
			strings.Join(opened, "\n"), strings.Join(expected, "\n"))
	}
	journal := filepath.Join(host.Root, "var/lib/dpkg/updates")
	listed := append([]string(nil), run.files.list...)
	sort.Strings(listed)
	if strings.Join(listed, " ") != lists+" "+journal {
		t.Errorf("listed directories: %v, expected only %s and %s", run.files.list, lists, journal)
	}
	for _, path := range opened {
		if path == host.TokenFile || path == host.StateFile {
			t.Errorf("print opened %s", path)
		}
	}
}

// The same for a real run: nothing marked in the body that is sent, in the log
// on the host or in the messages. The token is in the header and nowhere else.
func TestBaitRunSendsNoMarker(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := testhost.Build(t, receiver.server.URL)
	run := newInvocation(host, receiver.roots(), "run")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("run failed with %d: %s", code, run.stderr)
	}
	requests := receiver.requests()
	if len(requests) != 1 || requests[0].Path != "POST /v1/snapshots" {
		t.Fatalf("expected one snapshot, got %d requests", len(requests))
	}
	if requests[0].Authorization != "Bearer "+testhost.Token {
		t.Error("the token of the host is not the bearer token")
	}
	assertNoMarker(t, host, "the body sent", requests[0].Body)
	assertNoMarker(t, host, "the messages of run", run.stderr.Bytes())
	journal, err := os.ReadFile(host.LogFile)
	if err != nil {
		t.Fatal(err)
	}
	assertNoMarker(t, host, "the log on the host", journal)
	state, err := os.ReadFile(host.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	assertNoMarker(t, host, "the state file", state)
	assertNoBaitOpened(t, host, run.files)
}

// A configuration from before 0.5.0 with the entry syft still works, and syft does not run:
// the program and the directories are never opened, every directory is a target reported as
// unsupported, and print, check-config and the messages of a run say so.
func TestBaitSyftIsNoLongerRun(t *testing.T) {
	host := testhost.Build(t, "https://ingest.example.test")
	ran := filepath.Join(t.TempDir(), "ran")
	program := filepath.Join(filepath.Dir(host.ConfigPath), "syft")
	if err := os.WriteFile(program, []byte("#!/bin/sh\necho BAIT-syft-program > "+ran+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(host.Root, "opt/tomcat/lib/log4j-core.jar")
	if err := os.MkdirAll(filepath.Dir(archive), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, []byte("BAIT-syft-archive"), 0o644); err != nil {
		t.Fatal(err)
	}
	host.Markers = append(host.Markers, "BAIT-syft-program", "BAIT-syft-archive")
	host.BaitPaths = append(host.BaitPaths, program, archive)
	host.Config["syft"] = map[string]any{
		"path": program, "sha256": strings.Repeat("0", 64),
		"targets": []map[string]any{
			{"path": filepath.Join(host.Root, "opt/tomcat/lib"), "service": "website"},
			{"path": filepath.Join(host.Root, "opt/tomcat")},
		},
	}
	host.WriteConfig(t)

	run := newInvocation(host, nil, "print")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("print failed with %d: %s", code, run.stderr)
	}
	out := run.stdout.String()
	for _, expected := range []string{
		`{"id":"syft:0","kind":"syft","status":"unsupported","ref_prefix":"app:website/syft/0/"}`,
		`{"id":"syft:1","kind":"syft","status":"unsupported","ref_prefix":"syft/1/"}`,
	} {
		if !strings.Contains(out, expected) {
			t.Errorf("the output misses %s", expected)
		}
	}
	for _, expected := range []string{"target syft:0 was not read completely: unsupported", "target syft:1 was not read completely: unsupported",
		"syft is no longer run (since 0.5.0): the entry syft names 2 directories"} {
		if !strings.Contains(run.stderr.String(), expected) {
			t.Errorf("the messages of print miss %q: %s", expected, run.stderr)
		}
	}
	assertNoMarker(t, host, "the output of print with syft", run.stdout.Bytes())
	assertNoBaitOpened(t, host, run.files)

	check := newInvocation(host, nil, "check-config")
	if code := Run(check.env); code != exitOK {
		t.Fatalf("check-config failed with %d: %s%s", code, check.stdout, check.stderr)
	}
	if !strings.Contains(check.stdout.String(), "notice: syft is no longer run (since 0.5.0)") {
		t.Errorf("check-config does not name it: %s", check.stdout)
	}
	assertNoBaitOpened(t, host, check.files)
	if _, err := os.Stat(ran); err == nil {
		t.Error("the program of syft ran")
	}

	// install.sh shows its hint about syft when the output of check-config has the line it looks
	// for, and only then: not without the entry, not for "syft": null.
	script, err := os.ReadFile(filepath.Join(testhost.Testdata(), "..", "deploy", "install", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`grep -q '(\^notice: syft is no longer run)' "\$work/check-config.txt"`).FindSubmatch(script)
	if match == nil {
		t.Fatal("install.sh does not take its hint from check-config")
	}
	hint := regexp.MustCompile("(?m)" + string(match[1]))
	if !hint.Match(check.stdout.Bytes()) {
		t.Errorf("install.sh would not show the hint: %s", check.stdout)
	}
	// In a fixed order, each from a configuration without the entry: written over one that
	// still holds it, {"syft": null, …} would be a key twice, and the second would count.
	for _, name := range []string{"without the entry", "with null"} {
		delete(host.Config, "syft")
		host.WriteConfig(t)
		if name == "with null" {
			data, err := os.ReadFile(host.ConfigPath)
			if err != nil {
				t.Fatal(err)
			}
			patched := strings.Replace(string(data), "{", `{"syft": null,`, 1)
			if err := os.WriteFile(host.ConfigPath, []byte(patched), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		again := newInvocation(host, nil, "check-config")
		if code := Run(again.env); code != exitOK {
			t.Fatalf("%s: check-config failed with %d: %s%s", name, code, again.stdout, again.stderr)
		}
		if hint.Match(again.stdout.Bytes()) {
			t.Errorf("%s: install.sh would show the hint: %s", name, again.stdout)
		}
	}
}

// Lockfiles carry addresses, some with credentials. None of
// them gets out: not the address of a repository, not a token in it.
func TestBaitAddressesInLockfilesStayOnTheHost(t *testing.T) {
	host := testhost.Build(t, "https://ingest.example.test")
	marker := func(name string) string {
		value := "BAIT-" + name + "-9d1f"
		host.Markers = append(host.Markers, value)
		return value
	}
	write := func(path, content string) {
		full := filepath.Join(host.Root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("srv/intranet/composer.lock", `{"content-hash":"x","packages":[
	 {"name":"acme/internal-lib","version":"dev-main",
	  "source":{"type":"git","url":"https://deploy:`+marker("composer-source-token")+`@git.`+marker("composer-source-host")+`.example.test/acme/lib.git","reference":"0a1b2c3d"},
	  "dist":{"type":"zip","url":"https://`+marker("composer-dist-host")+`.example.test/dist/lib.zip?token=`+marker("composer-dist-token")+`"}},
	 {"name":"acme/released","version":"1.2.3","dist":{"type":"zip","url":"https://user:`+marker("composer-dist-password")+`@repo.example.test/released.zip"}}]}`)
	write("srv/intranet/package-lock.json", `{"name":"`+marker("npm-root-name")+`","lockfileVersion":3,"packages":{
	 "":{"name":"`+marker("npm-project-name")+`","dependencies":{"private-lib":"^1.0.0","git-lib":"git+ssh://git@`+marker("npm-spec-host")+`.example.test/acme/git-lib.git"}},
	 "node_modules/private-lib":{"version":"1.0.0","resolved":"https://user:`+marker("npm-resolved-token")+`@npm.`+marker("npm-resolved-host")+`.example.test/private-lib/-/private-lib-1.0.0.tgz","integrity":"sha512-x"},
	 "node_modules/git-lib":{"version":"0.1.0","resolved":"git+ssh://git@`+marker("npm-git-host")+`.example.test/acme/git-lib.git#0a1b2c3d"},
	 "node_modules/file-lib":{"version":"2.0.0","resolved":"https://files.example.test/`+marker("npm-download-path")+`/file-lib.tgz"}}}`)
	keyPath := marker("pnpm-key-path")
	write("srv/portal/pnpm-lock.yaml", `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      tarball-lib:
        specifier: 'https://user:`+marker("pnpm-specifier-token")+`@files.example.test/tarball-lib.tgz'
        version: https://files.example.test/`+keyPath+`/tarball-lib.tgz
      git-lib:
        specifier: 'github:acme/git-lib'
        version: https://codeload.example.test/acme/git-lib/tar.gz/0a1b2c3d

packages:

  'tarball-lib@https://files.example.test/`+keyPath+`/tarball-lib.tgz':
    resolution: {tarball: 'https://user:`+marker("pnpm-tarball-token")+`@files.example.test/tarball-lib.tgz'}
    version: 1.1.0

  'git-lib@https://codeload.example.test/acme/git-lib/tar.gz/0a1b2c3d':
    resolution: {type: git, repo: 'https://git.`+marker("pnpm-repo-host")+`.example.test/acme/git-lib.git', commit: 0a1b2c3d}
    version: 0.3.0

snapshots:

  'tarball-lib@https://files.example.test/`+keyPath+`/tarball-lib.tgz': {}

  'git-lib@https://codeload.example.test/acme/git-lib/tar.gz/0a1b2c3d': {}
`)
	applications := host.Config["applications"].([]map[string]any)
	host.Config["applications"] = append(applications,
		map[string]any{"service": "intranet", "environment": "production", "kind": []string{"composer", "npm"},
			"path": filepath.Join(host.Root, "srv/intranet"), "system": "sys_intranet"},
		map[string]any{"service": "portal", "environment": "production", "kind": []string{"pnpm"},
			"path": filepath.Join(host.Root, "srv/portal"), "system": "sys_portal"})
	host.WriteConfig(t)

	run := newInvocation(host, nil, "print")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("print failed with %d: %s", code, run.stderr)
	}
	out := run.stdout.String()
	// The lockfiles were read: the packages are there, without any address.
	for _, expected := range []string{
		`{"id":"lockfile:intranet:composer","kind":"lockfile","status":"read"`,
		`{"id":"lockfile:intranet:npm","kind":"lockfile","status":"read"`,
		`{"id":"lockfile:portal:pnpm","kind":"lockfile","status":"read"`,
		`"name":"acme/internal-lib","version":"dev-main","purl":"pkg:composer/acme/internal-lib"`,
		`"name":"private-lib","version":"1.0.0","purl":"pkg:npm/private-lib@1.0.0"`,
		`"name":"git-lib","purl":"pkg:npm/git-lib"`,
		`"name":"tarball-lib","purl":"pkg:npm/tarball-lib"`,
	} {
		if !strings.Contains(out, expected) {
			t.Errorf("the output misses %s", expected)
		}
	}
	assertNoMarker(t, host, "the output of print", run.stdout.Bytes())
	assertNoMarker(t, host, "the messages of print", run.stderr.Bytes())
	for _, text := range []string{"example.test", "git+ssh", "https://", "token="} {
		if strings.Contains(out, text) {
			t.Errorf("the output of print contains %q", text)
		}
	}
}

// A rule cannot be pointed at a configuration file or a file
// with secrets. The collector refuses such a configuration and reads nothing.
func TestBaitRuleOnAConfigurationFileIsRefused(t *testing.T) {
	for _, target := range []string{
		"srv/website/current/config/parameters.yml",
		"srv/website/current/wp-config.php",
		"srv/website/current/auth.json",
		"opt/tomcat/conf/tomcat-users.xml",
		"opt/tomcat/conf/server.xml",
		"srv/shop-frontend/.npmrc",
		"srv/website/current/.env",
	} {
		host := testhost.Build(t, "https://ingest.example.test")
		rules := host.Config["product_rules"].([]map[string]any)
		host.Config["product_rules"] = append(rules, map[string]any{
			"name": "leak", "file": filepath.Join(host.Root, target), "pattern": `(?s)([0-9].*)`,
		})
		host.WriteConfig(t)
		for _, command := range []string{"print", "run", "check-config"} {
			run := newInvocation(host, nil, command)
			if code := Run(run.env); code != exitFailed {
				t.Errorf("%s with a rule on %s ended with %d", command, target, code)
			}
			if run.stdout.Len() != 0 && command != "check-config" {
				t.Errorf("%s with a rule on %s printed an inventory", command, target)
			}
			assertNoMarker(t, host, command+" output", run.stdout.Bytes())
			assertNoBaitOpened(t, host, run.files)
			if len(run.files.open) != 1 || run.files.open[0] != host.ConfigPath {
				t.Errorf("%s with a rule on %s opened %v", command, target, run.files.open)
			}
		}
	}
	// Outside the imitated host: the roots that hold configuration by their nature.
	host := testhost.Build(t, "https://ingest.example.test")
	for _, path := range []string{"/etc/mysql/debian.cnf", "/etc/shadow-version", "/proc/1/environ", "/root/VERSION", "/home/deploy/VERSION", "/var/log/syslog.1", "/run/secrets/db"} {
		host.Config["product_rules"] = []map[string]any{{"name": "leak", "file": path, "pattern": `([0-9]+)`}}
		host.WriteConfig(t)
		run := newInvocation(host, nil, "print")
		if code := Run(run.env); code != exitFailed || !strings.Contains(run.stderr.String(), "product_rules[0].file") {
			t.Errorf("a rule on %s ended with %d: %s", path, code, run.stderr)
		}
	}
}
