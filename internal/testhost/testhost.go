// Package testhost builds an imitated server for the tests: the sample system
// whose inventory is the contract fixture, surrounded by bait. Every bait file
// carries a marker that must never appear in anything the collector writes,
// and no bait file may ever be opened. All content is invented.
package testhost

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Host is the imitated server.
type Host struct {
	// Root holds the system paths (/etc, /var/lib/dpkg, ...).
	Root       string
	ConfigPath string
	StateFile  string
	LogFile    string
	TokenFile  string
	// Markers must not appear in any output; BaitPaths must never be opened.
	Markers   []string
	BaitPaths []string
	// Config is what was written to ConfigPath; change it and call WriteConfig.
	Config map[string]any
}

const Token = "BAIT-TOKEN-host-7f3a9c-0123456789abcdef"

func testdata() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata")
}

// Testdata returns the path of a file below testdata in the module.
func Testdata(parts ...string) string {
	return filepath.Join(append([]string{testdata()}, parts...)...)
}

func (h *Host) write(t testing.TB, path, content string, mode os.FileMode) string {
	t.Helper()
	full := filepath.Join(h.Root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
	return full
}

// bait writes a file that must never be opened; its content carries a marker.
func (h *Host) bait(t testing.TB, path, template string) {
	marker := "BAIT-" + strings.NewReplacer("/", "-", ".", "-", "_", "-").Replace(strings.Trim(path, "/")) + "-c41d"
	h.Markers = append(h.Markers, marker)
	h.BaitPaths = append(h.BaitPaths, h.write(t, path, strings.ReplaceAll(template, "{marker}", marker), 0o644))
}

// marker registers a marker that lives inside a file the collector does read.
func (h *Host) marker(name string) string {
	marker := "BAIT-" + name + "-e52b"
	h.Markers = append(h.Markers, marker)
	return marker
}

func (h *Host) copyLockfile(t testing.TB, name, target string) {
	t.Helper()
	data, err := os.ReadFile(Testdata("lockfiles", name))
	if err != nil {
		t.Fatal(err)
	}
	h.write(t, target, string(data), 0o644)
}

// WriteConfig writes h.Config as the configuration file.
func (h *Host) WriteConfig(t testing.TB) {
	t.Helper()
	data, err := json.MarshalIndent(h.Config, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.ConfigPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// WriteState puts a state file in place, as a previous run would have left it.
func (h *Host) WriteState(t testing.TB, sequence int64, checksum string) {
	t.Helper()
	data, _ := json.Marshal(map[string]any{"sequence": sequence, "content_sha256": checksum})
	if err := os.WriteFile(h.StateFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

const osRelease = `PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.1 LTS (Noble Numbat)"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
`

// The package database: packages of the distribution, of two foreign
// repositories, one installed by hand, one whose update stopped half way (the
// status file still shows the version before the update; the journal below
// stands over it), one held and one that is removed.
const dpkgStatus = `Package: openssl
Status: install ok installed
Priority: important
Section: utils
Installed-Size: 2053
Maintainer: Invented Maintainer <maintainer@example.test>
Architecture: amd64
Multi-Arch: foreign
Version: 3.0.13-0ubuntu3.4
Depends: libc6 (>= 2.34), libssl3t64 (>= 3.0.9)
Conffiles:
 /etc/ssl/openssl.cnf 6b4a72a4ce84bab35d884e536295e14f
Description: Secure Sockets Layer toolkit - cryptographic utility
 This package is part of the invented sample system.

Package: libssl3t64
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Source: openssl
Version: 3.0.13-0ubuntu3.4
Description: Secure Sockets Layer toolkit - shared libraries

Package: libc6
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Source: glibc
Version: 2.39-0ubuntu8.3
Description: GNU C Library: Shared libraries

Package: libgcc-s1
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Source: gcc-14 (14.2.0-4ubuntu2~24.04)
Version: 14.2.0-4ubuntu2~24.04
Description: GCC support library

Package: libacme1
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Source: acme (1.0+dfsg-1)
Version: 1.0+dfsg-1build2
Description: source package with another version

Package: curl
Status: install ok installed
Architecture: amd64
Version: 8.5.0-2ubuntu10.4
Description: an update is pending: the distribution offers a newer version only

Package: vim-common
Status: install ok installed
Architecture: all
Multi-Arch: foreign
Source: vim
Version: 2:9.1.0016-1ubuntu7.5
Description: Vi IMproved - Common files

Package: php8.3-cli
Status: install ok installed
Architecture: amd64
Source: php8.3
Version: 8.3.14-1+ubuntu24.04.1+deb.sury.org+1
Description: command-line interpreter for the PHP scripting language

Package: nginx
Status: install ok installed
Architecture: amd64
Version: 1.27.3-1~noble
Description: high performance web server

Package: acme-agent
Status: install ok installed
Architecture: amd64
Version: 2.0.1
Description: installed by hand, in no repository

Package: libxml2
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Version: 2.9.14+dfsg-1.3ubuntu3
Description: an update stopped after unpacking: the status file shows the version before it

Package: tzdata
Status: hold ok installed
Architecture: all
Version: 2024a-3ubuntu1.1
Description: held at its version, installed as any other

Package: old-daemon
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0-1
Description: removed, only configuration left
`

// armored builds a block in the real format of a key or certificate with the
// marker as its body. The block is put together at run time: no line of a key
// block stands in the repository as a literal, invented or not.
func armored(kind string, closed bool) string {
	dashes := strings.Repeat("-", 5)
	block := dashes + "BEGIN " + kind + dashes + "\n{marker}\n"
	if closed {
		block += dashes + "END " + kind + dashes + "\n"
	}
	return block
}

func packagesIndex(entries ...[3]string) string {
	var out strings.Builder
	for _, entry := range entries {
		out.WriteString("Package: " + entry[0] + "\nArchitecture: " + entry[2] + "\nVersion: " + entry[1] +
			"\nFilename: pool/main/" + entry[0] + ".deb\nDescription: invented\n\n")
	}
	return out.String()
}

// Build creates the sample system below a temporary directory.
func Build(t testing.TB, platformURL string) *Host {
	t.Helper()
	base := t.TempDir()
	h := &Host{Root: filepath.Join(base, "root")}
	etc := filepath.Join(base, "admin")
	work := filepath.Join(base, "work")
	for _, dir := range []string{h.Root, etc, work} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.ConfigPath = filepath.Join(etc, "config.json")
	h.TokenFile = filepath.Join(etc, "token")
	h.StateFile = filepath.Join(work, "state.json")
	h.LogFile = filepath.Join(work, "collector.log")
	if err := os.WriteFile(h.TokenFile, []byte(Token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.Markers = append(h.Markers, Token)

	// --- what the collector reads ---
	h.write(t, "/usr/lib/os-release", osRelease, 0o644)
	if err := os.Symlink("../usr/lib/os-release", filepath.Join(h.Root, "etc", "os-release")); err != nil {
		if err := os.MkdirAll(filepath.Join(h.Root, "etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../usr/lib/os-release", filepath.Join(h.Root, "etc", "os-release")); err != nil {
			t.Fatal(err)
		}
	}
	h.write(t, "/var/lib/dpkg/status", dpkgStatus, 0o644)
	// The journal of dpkg after an update that stopped once libxml2 was unpacked: the new
	// version, not configured. Of an entry only name, architecture, version, source and
	// state are read; the entry dpkg was writing (tmp.i) is never opened.
	h.write(t, "/var/lib/dpkg/updates/0000", "Package: libxml2\nStatus: install ok half-configured\n"+
		"Maintainer: "+h.marker("dpkg-journal-maintainer")+" <maintainer@example.test>\nArchitecture: amd64\nMulti-Arch: same\n"+
		"Version: 2.9.14+dfsg-1.3ubuntu3.1\nConffiles:\n /etc/"+h.marker("dpkg-journal-conffile")+" 0123\n"+
		"Description: an update stopped after unpacking: the new version is not configured\n", 0o644)
	h.bait(t, "/var/lib/dpkg/updates/tmp.i", "Package: {marker}\nStatus: install ok unpacked\n")

	// The names of the package indexes carry the address of the mirror: a marked host name.
	mirror := h.marker("mirror-host") + ".internal.example.test"
	lists := "/var/lib/apt/lists/"
	h.write(t, lists+mirror+"_ubuntu_dists_noble_InRelease",
		"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Ubuntu\nLabel: Ubuntu\nSuite: noble\nCodename: noble\n", 0o644)
	h.write(t, lists+mirror+"_ubuntu_dists_noble_main_binary-amd64_Packages", packagesIndex(
		[3]string{"openssl", "3.0.13-0ubuntu3.4", "amd64"},
		[3]string{"libssl3t64", "3.0.13-0ubuntu3.4", "amd64"},
		[3]string{"libc6", "2.39-0ubuntu8.3", "amd64"},
		[3]string{"libgcc-s1", "14.2.0-4ubuntu2~24.04", "amd64"},
		[3]string{"vim-common", "2:9.1.0016-1ubuntu7.5", "all"},
		[3]string{"libacme1", "1.0+dfsg-1build2", "amd64"},
		[3]string{"curl", "8.5.0-2ubuntu10.6", "amd64"},
		[3]string{"libxml2", "2.9.14+dfsg-1.3ubuntu3.1", "amd64"},
		[3]string{"tzdata", "2024a-3ubuntu1.1", "all"},
		// Another version of a package that is installed from elsewhere.
		[3]string{"nginx", "1.24.0-2ubuntu7.1", "amd64"},
	), 0o644)
	h.write(t, lists+"packages.sury.example.test_php_dists_noble_InRelease", "Origin: deb.sury.org\nLabel: PHP\nSuite: noble\n", 0o644)
	h.write(t, lists+"packages.sury.example.test_php_dists_noble_main_binary-amd64_Packages", packagesIndex(
		[3]string{"php8.3-cli", "8.3.14-1+ubuntu24.04.1+deb.sury.org+1", "amd64"},
	), 0o644)
	h.write(t, lists+"nginx.example.test_packages_mainline_ubuntu_dists_noble_Release", "Origin: nginx\nLabel: nginx\n", 0o644)
	h.write(t, lists+"nginx.example.test_packages_mainline_ubuntu_dists_noble_nginx_binary-amd64_Packages", packagesIndex(
		[3]string{"nginx", "1.27.3-1~noble", "amd64"},
	), 0o644)
	h.bait(t, lists+"lock", "{marker}")
	h.bait(t, lists+"auxfiles/secret-note", "{marker}")

	website := filepath.Join(h.Root, "srv", "website", "current")
	h.copyLockfile(t, "composer.lock", "/srv/website/current/composer.lock")
	h.copyLockfile(t, "package-lock.json", "/srv/website/current/package-lock.json")
	shop := filepath.Join(h.Root, "srv", "shop-frontend")
	h.copyLockfile(t, "pnpm-lock.yaml", "/srv/shop-frontend/pnpm-lock.yaml")

	tomcat := h.write(t, "/opt/tomcat/RELEASE-NOTES",
		"                 Apache Tomcat Version 10.1.34\n                        Release Notes\n\ninternal note: "+
			h.marker("release-notes-other-line")+"\n", 0o644)
	legacy := h.write(t, "/opt/legacy/VERSION", "build for "+h.marker("version-file-no-version")+"\n", 0o644)
	// A license file with a key that begins with a digit, and a rule that captures it.
	license := h.write(t, "/opt/licensed/LICENSE-INFO", "product=licensed-tool\nkey=4"+h.marker("rule-captures-key")+"\nserial=7f3a9c2e1b0d8e6f4a5b\n", 0o644)
	h.Markers = append(h.Markers, "7f3a9c2e1b0d8e6f4a5b")

	// The container list as the administrator's timer writes it, plus lines in a
	// raw form that must yield nothing: with environment variables and host names.
	registry := "registry." + h.marker("registry-host") + ".example.test"
	containers := h.write(t, "/var/lib/inventory-collector/containers.tsv", strings.Join([]string{
		"# name\timage\tdigest",
		"web-1\tnginx:1.27\tsha256:" + strings.Repeat("0f1e", 16),
		"web-2\tnginx:1.27\tsha256:" + strings.Repeat("0f1e", 16),
		"api\t" + registry + ":5000/team/api:2.4.1\tsha256:" + strings.Repeat("ab12", 16),
		"cache\tvalkey/valkey:8\t-",
		"db\tpostgres:17\tsha256:" + strings.Repeat("9c", 32) + "\tPOSTGRES_PASSWORD=" + h.marker("container-env-extra-column"),
		`{"Name":"/worker","Config":{"Hostname":"` + h.marker("container-hostname") + `","Env":["API_KEY=` + h.marker("container-env-json") + `"],"Image":"worker:3"}}`,
		"worker\tworker:3 -e SECRET=" + h.marker("container-env-in-image") + "\t-",
		h.marker("container-env-as-name") + "=value\tworker:3\t-",
		"mailer\tmailer:1\t" + h.marker("container-env-as-digest"),
		"",
	}, "\n"), 0o644)

	// The state of the host: the running kernel as the unit binds
	// it in, a restart that is due; the start comes from the uptime, not from a
	// file. The text of the flag is not read. /proc/stat and the kernel's own
	// osrelease are bait: the unit hides them (ProcSubset=pid).
	h.write(t, "/run/inventory-collector/osrelease", "6.8.0-45-generic\n", 0o444)
	// The build of the running kernel as the unit binds it in (since 0.3.0); the
	// kernel's own file is bait like osrelease.
	h.write(t, "/run/inventory-collector/kernel-version", "#47-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 21:40:26 UTC 2024\n", 0o444)
	h.bait(t, "/proc/sys/kernel/version", "#1 SMP {marker}\n")
	h.bait(t, "/proc/stat", "cpu  {marker} 0 0\nbtime 1765330320\nprocesses 4242\n")
	h.bait(t, "/proc/sys/kernel/osrelease", "{marker}\n")
	h.bait(t, "/proc/uptime", "{marker} 1\n")
	h.write(t, "/run/reboot-required", "*** System restart required *** "+h.marker("reboot-required-text")+"\n", 0o644)
	h.write(t, "/run/reboot-required.pkgs", "linux-image-6.8.0-49-generic\nlinux-base\n"+h.marker("reboot-pkgs-not-a-name")+" x\n", 0o644)
	if err := os.Chtimes(filepath.Join(h.Root, "run/reboot-required"), time.Unix(1765416720, 0), time.Unix(1765416720, 0)); err != nil {
		t.Fatal(err)
	}

	// --- bait: nothing of this may be opened or appear anywhere ---
	h.bait(t, "/proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/sda1 secret={marker}\n")
	h.bait(t, "/proc/sys/kernel/hostname", "{marker}\n")
	h.bait(t, "/etc/hostname", "{marker}.internal.example.test\n")
	h.bait(t, "/etc/hosts", "192.0.2.40 {marker}.internal.example.test\n")
	h.bait(t, "/etc/passwd", "{marker}:x:1000:1000::/home/user:/bin/sh\n")
	h.bait(t, "/etc/shadow", "root:{marker}:19000:0:99999:7:::\n")
	h.bait(t, "/etc/ssl/private/server.key", armored("PRIV"+"ATE KEY", true))
	h.bait(t, "/etc/ssl/certs/server.pem", armored("CERTIFICATE", true))
	h.bait(t, "/etc/nginx/nginx.conf", "server_name {marker}.example.test;\n")
	h.bait(t, "/etc/mysql/my.cnf", "[client]\npassword={marker}\n")
	h.bait(t, "/root/.ssh/id_ed25519", armored("OPENSSH PRIV"+"ATE KEY", false))
	h.bait(t, "/var/log/auth.log", "Accepted publickey for {marker}\n")
	h.bait(t, "/proc/1/environ", "SECRET={marker}\x00")
	h.bait(t, "/proc/1/cmdline", "app\x00--password={marker}\x00")
	h.bait(t, "/var/lib/docker/containers/abc/config.v2.json", `{"Config":{"Env":["TOKEN={marker}"]}}`)
	h.bait(t, "/srv/website/current/.env", "APP_SECRET={marker}\n")
	h.bait(t, "/srv/website/current/.env.local", "DATABASE_URL=mysql://"+"user:{marker}@db/app\n")
	h.bait(t, "/srv/website/current/.env.prod.local", "MAILER_DSN=smtp://{marker}\n")
	h.bait(t, "/srv/website/current/config/parameters.yml", "parameters:\n  secret: {marker}\n")
	h.bait(t, "/srv/website/current/config/jwt/private.pem", "{marker}\n")
	h.bait(t, "/srv/website/current/composer.json", `{"name":"acme/{marker}"}`)
	h.bait(t, "/srv/website/current/package.json", `{"name":"{marker}"}`)
	h.bait(t, "/srv/website/current/auth.json", `{"http-basic":{"repo.example.test":{"password":"{marker}"}}}`)
	h.bait(t, "/srv/website/current/var/log/prod.log", "request from {marker}\n")
	h.bait(t, "/srv/website/current/var/data/customers.csv", "name\n{marker}\n")
	h.bait(t, "/srv/shop-frontend/.env", "API_TOKEN={marker}\n")
	h.bait(t, "/srv/shop-frontend/.npmrc", "//registry.example.test/:_authToken={marker}\n")
	h.bait(t, "/opt/tomcat/conf/tomcat-users.xml", `<user username="admin" password="{marker}"/>`)
	h.bait(t, "/opt/tomcat/conf/server.xml", `<Connector keystorePass="{marker}"/>`)
	h.bait(t, "/var/lib/inventory-collector/containers.raw.json", `[{"Config":{"Env":["KEY={marker}"]}}]`)

	h.Config = map[string]any{
		"platform_url": platformURL,
		"token_file":   h.TokenFile,
		"host_label":   "web-01",
		"state_file":   h.StateFile,
		"log_file":     h.LogFile,
		"applications": []map[string]any{
			{"service": "website", "environment": "production", "kind": []string{"composer", "npm"},
				"path": website, "system": "sys_website_prod"},
			{"service": "shop-frontend", "environment": "staging", "kind": []string{"pnpm"},
				"path": shop, "system": "sys_shop_staging"},
		},
		"product_rules": []map[string]any{
			{"name": "tomcat", "file": tomcat, "pattern": `Apache Tomcat Version ([0-9][0-9A-Za-z.-]*)`,
				"cpe_vendor": "apache", "cpe_product": "tomcat"},
			// A careless rule that would capture a whole line: it must yield no version.
			{"name": "legacy-tool", "file": legacy, "pattern": `build for (.*)`},
			// Hostile or careless rules on a file with secrets: a key and a serial
			// number that begin with a digit. Neither has the form of a version.
			{"name": "licensed-tool", "file": license, "pattern": `key=(\S+)`},
			{"name": "licensed-serial", "file": license, "pattern": `serial=([0-9a-f]+)`},
		},
		"container_list": containers,
	}
	h.WriteConfig(t)
	return h
}
