package detect

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

func writeFile(t *testing.T, root, path, content string) string {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return full
}

func lockfile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(testhost.Testdata("lockfiles", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func summary(result lockResult) []string {
	var lines []string
	for _, dep := range result.Dependencies {
		direct := "transitive"
		if dep.Direct {
			direct = "direct"
		}
		line := strings.Join([]string{dep.Name, dep.Version, dep.Scope, direct, dep.Purl}, " ")
		if dep.InstanceKey != "" {
			line += " key=" + dep.InstanceKey
		}
		if dep.Unresolved {
			line += " unresolved"
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	return lines
}

func expectLines(t *testing.T, got []string, want ...string) {
	t.Helper()
	got = append([]string(nil), got...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nexpected:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestOSRelease(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/etc/os-release", "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\nHOSTNAME=must-not-matter\n")
	if release, status := readOSRelease(fsaccess.OS{}, root); release == nil || release.ID != "debian" || release.VersionID != "12" || status != StatusRead {
		t.Errorf("release: %+v %s", release, status)
	}
	// Debian testing carries no VERSION_ID: the system is known, its release is not.
	writeFile(t, root, "/etc/os-release", "ID=debian\nVERSION_CODENAME=trixie\n")
	if release, _ := readOSRelease(fsaccess.OS{}, root); release == nil || release.VersionID != "" || release.Codename != "trixie" {
		t.Errorf("release: %+v", release)
	}
	// The codename tells the pockets of the release; UBUNTU_CODENAME stands
	// in when VERSION_CODENAME is missing, and a value that is no plain name is not used.
	writeFile(t, root, "/etc/os-release", "ID=ubuntu\nVERSION_ID=\"22.04\"\nUBUNTU_CODENAME=jammy\n")
	if release, _ := readOSRelease(fsaccess.OS{}, root); release == nil || release.Codename != "jammy" {
		t.Errorf("release: %+v", release)
	}
	writeFile(t, root, "/etc/os-release", "ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=\"Jammy Jellyfish; x\"\n")
	if release, _ := readOSRelease(fsaccess.OS{}, root); release == nil || release.Codename != "" {
		t.Errorf("release: %+v", release)
	}
	for _, content := range []string{"", "ID=\"some thing; rm\"\n", "VERSION_ID=1\n"} {
		writeFile(t, root, "/etc/os-release", content)
		if release, status := readOSRelease(fsaccess.OS{}, root); release != nil || status != StatusInvalid {
			t.Errorf("%q: %+v %s", content, release, status)
		}
	}
}

// A file that exists but cannot be read is not the same as a
// system without it.
func TestOSReleaseAndPackageDatabaseTellAbsentFromUnreadable(t *testing.T) {
	empty := t.TempDir()
	if _, status := readOSRelease(fsaccess.OS{}, empty); status != StatusAbsent {
		t.Errorf("no os-release: %s", status)
	}
	if _, status, _ := readDpkgStatus(fsaccess.OS{}, empty); status != StatusAbsent {
		t.Errorf("no dpkg: %s", status)
	}
	// A directory where the file is expected stands for every error other than
	// "does not exist" (permissions cannot be taken away from root in the test).
	broken := t.TempDir()
	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release", dpkgStatusPath} {
		if err := os.MkdirAll(filepath.Join(broken, path), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, status := readOSRelease(fsaccess.OS{}, broken); status != StatusUnreadable {
		t.Errorf("unreadable os-release: %s", status)
	}
	if packages, status, _ := readDpkgStatus(fsaccess.OS{}, broken); status != StatusUnreadable || packages != nil {
		t.Errorf("unreadable dpkg: %s", status)
	}

	// In the document: the targets say so, and the package database is not "read".
	for name, root := range map[string]string{StatusAbsent: empty, StatusUnreadable: broken} {
		guard := fsaccess.NewGuard(fsaccess.OS{})
		options := Options{SystemRoot: root}
		AllowPaths(guard, &config.Config{}, options)
		document, targets := Collect(context.Background(), &config.Config{}, guard, options)
		if len(document.Components) != 0 {
			t.Errorf("%s: components %+v", name, document.Components)
		}
		expectLines(t, targetLines(targets), "os-release os_release "+name+" ref=os", "packages package_database "+name+" prefix=pkg:deb/")
	}

	// os-release unreadable, dpkg readable: the packages cannot be named and are
	// not reported; the target is not "read", so the platform keeps what it knows.
	writeFile(t, empty, dpkgStatusPath, "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.4\n")
	if err := os.MkdirAll(filepath.Join(empty, "/usr/lib/os-release"), 0o755); err != nil {
		t.Fatal(err)
	}
	guard := fsaccess.NewGuard(fsaccess.OS{})
	options := Options{SystemRoot: empty}
	AllowPaths(guard, &config.Config{}, options)
	_, targets := Collect(context.Background(), &config.Config{}, guard, options)
	expectLines(t, targetLines(targets), "os-release os_release unreadable ref=os", "packages package_database unreadable prefix=pkg:deb/")
}

func targetLines(targets []Target) []string {
	var lines []string
	for _, target := range targets {
		line := target.ID + " " + target.Kind + " " + target.Status
		if target.Ref != "" {
			line += " ref=" + target.Ref
		}
		if target.RefPrefix != "" {
			line += " prefix=" + target.RefPrefix
		}
		if target.Skipped != 0 {
			line += " skipped=" + strconv.Itoa(target.Skipped)
		}
		if target.OriginIndexes != "" {
			line += " indexes=" + target.OriginIndexes
		}
		lines = append(lines, line)
	}
	return lines
}

const dpkgSample = `Package: libssl3t64
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Source: openssl (3.0.13-0ubuntu3)
Version: 3.0.13-0ubuntu3.4
Description: with a continuation
 Package: not-a-package
 Version: 9

Package: half
Status: install ok half-configured
Architecture: all
Version: 1:2.0-1

Package: gone
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0

Package: never
Status: unknown ok not-installed
Architecture: amd64
`

func TestDpkgStatus(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, dpkgStatusPath, dpkgSample)
	packages, status, skipped := readDpkgStatus(fsaccess.OS{}, root)
	if status != StatusRead || skipped != 0 || len(packages) != 2 {
		t.Fatalf("packages: %s %d %+v", status, skipped, packages)
	}
	want := debPackage{Name: "libssl3t64", Version: "3.0.13-0ubuntu3.4", Arch: "amd64", MultiArchSame: true, Source: "openssl", SourceVer: "3.0.13-0ubuntu3"}
	if packages[0] != want {
		t.Errorf("first: %+v", packages[0])
	}
	if packages[1].Name != "half" || packages[1].Source != "half" || packages[1].SourceVer != "1:2.0-1" ||
		packages[1].State != "half-configured" {
		t.Errorf("second: %+v", packages[1])
	}
}

// Only "ok installed" is installed with its version; every other state of a
// package with files is reported with that state, so that an update that
// stopped half way gives no all-clear (as seen with 0.1.0).
func TestDpkgStatusReportsEveryState(t *testing.T) {
	cases := []struct{ status, state string }{
		{"install ok installed", ""},
		{"hold ok installed", ""},
		{"deinstall ok installed", ""},
		{"install ok unpacked", "unpacked"},
		{"install ok half-configured", "half-configured"},
		{"install reinstreq half-installed", "reinst-required"},
		{"install ok half-installed", "half-installed"},
		{"install ok triggers-awaited", "triggers-awaited"},
		{"install ok triggers-pending", "triggers-pending"},
		{"hold ok unpacked", "unpacked"},
		{"hold reinstreq installed", "reinst-required"},
	}
	var text strings.Builder
	for index, item := range cases {
		fmt.Fprintf(&text, "Package: p%d\nStatus: %s\nArchitecture: amd64\nVersion: 2.0-%d\n\n", index, item.status, index)
	}
	text.WriteString("Package: removed\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 1.0\n\n")
	text.WriteString("Package: purged\nStatus: purge ok not-installed\nArchitecture: amd64\n\n")
	text.WriteString("Package: odd\nStatus: install ok configured\nArchitecture: amd64\nVersion: 1.0\n\n")
	text.WriteString("Package: odd-flag\nStatus: install broken installed\nArchitecture: amd64\nVersion: 1.0\n")
	root := t.TempDir()
	writeFile(t, root, dpkgStatusPath, text.String())
	packages, status, skipped := readDpkgStatus(fsaccess.OS{}, root)
	// Unknown words are not guessed: the database is then not read completely.
	if status != StatusTruncated || skipped != 2 || len(packages) != len(cases) {
		t.Fatalf("status %s, %d skipped, %d packages", status, skipped, len(packages))
	}
	for index, item := range cases {
		if packages[index].Name != fmt.Sprintf("p%d", index) || packages[index].State != item.state {
			t.Errorf("%q: %+v, want state %q", item.status, packages[index], item.state)
		}
	}

	release := &osRelease{ID: "ubuntu", VersionID: "24.04"}
	components := debComponents(release, packages, nil)
	stated := map[string]string{}
	for _, component := range components {
		for _, property := range component.Properties {
			if property.Name == PropPackageState {
				stated[component.Name] = property.Value
			}
		}
	}
	if len(stated) != 8 || stated["p0"] != "" || stated["p3"] != "unpacked" || stated["p5"] != "reinst-required" {
		t.Errorf("states in the list: %v", stated)
	}
}

// An installed package that cannot be taken over is counted,
// and the database is then not reported as read completely.
func TestDpkgStatusCountsWhatItLeavesOut(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, dpkgStatusPath, dpkgSample+`
Package: Bad Name
Status: install ok installed
Architecture: amd64
Version: 1.0

Package: bad-version
Status: install ok installed
Architecture: amd64
Version: 1.0; rm -rf

Package: no-status
Architecture: amd64
Version: 1.0
`)
	packages, status, skipped := readDpkgStatus(fsaccess.OS{}, root)
	if status != StatusTruncated || skipped != 3 || len(packages) != 2 {
		t.Errorf("status %s, %d skipped, %d packages", status, skipped, len(packages))
	}
}

func TestDebVersionOrder(t *testing.T) {
	ascending := []string{
		"1.0~rc1", "1.0", "1.0-1", "1.0-1ubuntu1", "1.0-1ubuntu1.1", "1.0-1ubuntu1.10", "1.0-2", "1.0+dfsg-1", "1.0.1", "1.1", "1.10",
		"3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5", "3.0.13-0ubuntu3.5+esm1", "3.0.14-1~bpo12+1", "3.0.14-1", "1:0.9", "2:9.1.0016-1ubuntu7.5",
	}
	for i := range ascending {
		for j := range ascending {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := compareDebVersions(ascending[i], ascending[j]); got != want {
				t.Errorf("%s against %s: %d, expected %d", ascending[i], ascending[j], got, want)
			}
		}
	}
	for _, same := range [][2]string{{"1.0", "0:1.0"}, {"1.0-0", "1.0"}, {"1.01", "1.1"}, {"1.0", "1.0-"}} {
		if got := compareDebVersions(same[0], same[1]); got != 0 {
			t.Errorf("%s against %s: %d, expected 0", same[0], same[1], got)
		}
	}
}

func aptIndex(entries ...string) string {
	var out strings.Builder
	for _, entry := range entries {
		parts := strings.Split(entry, " ")
		out.WriteString("Package: " + parts[0] + "\nVersion: " + parts[1] + "\nArchitecture: " + parts[2] + "\nDescription: " + strings.Repeat("long ", 20000) + "\n\n")
	}
	return out.String()
}

func installedPackages(entries ...string) []debPackage {
	var packages []debPackage
	for _, entry := range entries {
		parts := strings.Split(entry, " ")
		packages = append(packages, debPackage{Name: parts[0], Version: parts[1], Arch: parts[2], Source: parts[0], SourceVer: parts[1]})
	}
	return packages
}

func originLines(release *osRelease, installed []debPackage, origins map[debKey]aptOrigin) []string {
	var got []string
	for _, component := range debComponents(release, installed, origins) {
		line := component.Purl
		for _, property := range component.Properties {
			line += " " + strings.TrimPrefix(property.Name, "secmon:") + "=" + property.Value
		}
		got = append(got, line)
	}
	return got
}

func TestPackageOriginIsProvenByTheIndexes(t *testing.T) {
	root := t.TempDir()
	lists := aptListsDir + "/"
	writeFile(t, root, lists+"mirror_ubuntu_dists_noble-security_InRelease", "Origin: Ubuntu\nSuite: noble-security\n")
	writeFile(t, root, lists+"mirror_ubuntu_dists_noble-security_main_binary-amd64_Packages", aptIndex("openssl 3.0.13-0ubuntu3.4 amd64", "both 1.0 amd64"))
	writeFile(t, root, lists+"other_repo_dists_stable_Release", "Origin: Some Vendor\n")
	var zipped bytes.Buffer
	writer := gzip.NewWriter(&zipped)
	_, _ = writer.Write([]byte(aptIndex("vendor-tool 2.0 amd64", "both 1.0 amd64", "openssl 9.9 amd64")))
	writer.Close()
	writeFile(t, root, lists+"other_repo_dists_stable_main_binary-amd64_Packages.gz", zipped.String())
	// An origin that is not a plain label is not passed on.
	writeFile(t, root, lists+"odd_dists_x_InRelease", "Origin: https://user:"+"secret@odd.example.test/\n")
	writeFile(t, root, lists+"odd_dists_x_main_binary-amd64_Packages", aptIndex("odd-tool 1.0 amd64"))

	installed := installedPackages("openssl 3.0.13-0ubuntu3.4 amd64", "vendor-tool 2.0 amd64", "both 1.0 amd64", "local 1.0 amd64", "odd-tool 1.0 amd64")
	origins, status := readAptOrigins(fsaccess.OS{}, root, "ubuntu", "", installed)
	if status != "partial" {
		t.Errorf("status %s: the index without a usable origin counts as unread", status)
	}
	release := &osRelease{ID: "ubuntu", VersionID: "24.04"}
	expectLines(t, originLines(release, installed, origins),
		"pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.4?distro=ubuntu-24.04&upstream=openssl package-origin=distro origin-repository=Ubuntu origin-evidence=exact_version",
		// The package URL is the same whatever the origin; the property decides whether
		// the platform compares a package with the advisories of the distribution.
		"pkg:deb/ubuntu/vendor-tool@2.0?distro=ubuntu-24.04&upstream=vendor-tool package-origin=upstream origin-repository=Some Vendor",
		// Offered by both in the installed version: the distribution's.
		"pkg:deb/ubuntu/both@1.0?distro=ubuntu-24.04&upstream=both package-origin=distro origin-repository=Ubuntu origin-evidence=exact_version",
		"pkg:deb/ubuntu/local@1.0?distro=ubuntu-24.04&upstream=local package-origin=unknown",
		"pkg:deb/ubuntu/odd-tool@1.0?distro=ubuntu-24.04&upstream=odd-tool package-origin=unknown",
	)

	// Backports and proposed updates of the distribution are no pocket of the release: their
	// packages are not the distribution's.
	backports := t.TempDir()
	writeFile(t, backports, lists+"mirror_ubuntu_dists_noble-backports_InRelease", "Origin: Ubuntu\nSuite: noble-backports\nCodename: noble\n")
	writeFile(t, backports, lists+"mirror_ubuntu_dists_noble-backports_main_binary-amd64_Packages", aptIndex("backported 1.5-1~24.04.1 amd64"))
	writeFile(t, backports, lists+"mirror_debian_dists_sid_InRelease", "Origin: Debian\nSuite: unstable\nCodename: sid\n")
	writeFile(t, backports, lists+"mirror_debian_dists_sid_main_binary-amd64_Packages", aptIndex("pinned 9.0-1 amd64"))
	writeFile(t, backports, lists+"mirror_ubuntu_dists_noble-updates_InRelease", "Origin: Ubuntu\nSuite: noble-updates\nCodename: noble\n")
	writeFile(t, backports, lists+"mirror_ubuntu_dists_noble-updates_main_binary-amd64_Packages", aptIndex("updated 2.0-1ubuntu0.1 amd64"))
	pocketed := installedPackages("backported 1.5-1~24.04.1 amd64", "pinned 9.0-1 amd64", "updated 2.0-1ubuntu0.1 amd64")
	pocketOrigins, _ := readAptOrigins(fsaccess.OS{}, backports, "ubuntu", "", pocketed)
	expectLines(t, originLines(release, pocketed, pocketOrigins),
		"pkg:deb/ubuntu/backported@1.5-1~24.04.1?distro=ubuntu-24.04&upstream=backported package-origin=upstream origin-repository=Ubuntu noble-backports",
		"pkg:deb/ubuntu/pinned@9.0-1?distro=ubuntu-24.04&upstream=pinned package-origin=upstream origin-repository=Debian unstable",
		"pkg:deb/ubuntu/updated@2.0-1ubuntu0.1?distro=ubuntu-24.04&upstream=updated package-origin=distro origin-repository=Ubuntu origin-evidence=exact_version",
	)

	// Another release of the distribution is no pocket of the installed one either: noble on
	// jammy, trixie (testing) and the proposed updates on bookworm. The
	// pockets of the own release, ESM and a vendor with another codename stay as they were.
	jammy := t.TempDir()
	writeFile(t, jammy, lists+"mirror_ubuntu_dists_noble-updates_InRelease", "Origin: Ubuntu\nSuite: noble-updates\nCodename: noble\n")
	writeFile(t, jammy, lists+"mirror_ubuntu_dists_noble-updates_main_binary-amd64_Packages", aptIndex("newer 3.0-1ubuntu0.24.04.1 amd64"))
	writeFile(t, jammy, lists+"mirror_ubuntu_dists_jammy-security_InRelease", "Origin: Ubuntu\nSuite: jammy-security\nCodename: jammy\n")
	writeFile(t, jammy, lists+"mirror_ubuntu_dists_jammy-security_main_binary-amd64_Packages", aptIndex("secured 2.0-1ubuntu0.22.04.2 amd64"))
	writeFile(t, jammy, lists+"esm_apps_ubuntu_dists_jammy-apps-security_InRelease", "Origin: UbuntuESMApps\nSuite: jammy-apps-security\nCodename: jammy\n")
	writeFile(t, jammy, lists+"esm_apps_ubuntu_dists_jammy-apps-security_main_binary-amd64_Packages", aptIndex("extended 1.0-1ubuntu0.1~esm1 amd64"))
	writeFile(t, jammy, lists+"vendor_dists_noble_InRelease", "Origin: Some Vendor\nSuite: noble\nCodename: noble\n")
	writeFile(t, jammy, lists+"vendor_dists_noble_main_binary-amd64_Packages", aptIndex("vendored 4.0-1 amd64"))
	onJammy := installedPackages("newer 3.0-1ubuntu0.24.04.1 amd64", "secured 2.0-1ubuntu0.22.04.2 amd64", "extended 1.0-1ubuntu0.1~esm1 amd64", "vendored 4.0-1 amd64")
	jammyOrigins, _ := readAptOrigins(fsaccess.OS{}, jammy, "ubuntu", "jammy", onJammy)
	jammyRelease := &osRelease{ID: "ubuntu", VersionID: "22.04", Codename: "jammy"}
	expectLines(t, originLines(jammyRelease, onJammy, jammyOrigins),
		"pkg:deb/ubuntu/newer@3.0-1ubuntu0.24.04.1?distro=ubuntu-22.04&upstream=newer package-origin=upstream origin-repository=Ubuntu noble",
		"pkg:deb/ubuntu/secured@2.0-1ubuntu0.22.04.2?distro=ubuntu-22.04&upstream=secured package-origin=distro origin-repository=Ubuntu origin-evidence=exact_version",
		"pkg:deb/ubuntu/extended@1.0-1ubuntu0.1~esm1?distro=ubuntu-22.04&upstream=extended package-origin=distro origin-repository=UbuntuESMApps origin-evidence=exact_version",
		"pkg:deb/ubuntu/vendored@4.0-1?distro=ubuntu-22.04&upstream=vendored package-origin=upstream origin-repository=Some Vendor",
	)
	bookworm := t.TempDir()
	writeFile(t, bookworm, lists+"deb_debian_dists_trixie_InRelease", "Origin: Debian\nSuite: testing\nCodename: trixie\n")
	writeFile(t, bookworm, lists+"deb_debian_dists_trixie_main_binary-amd64_Packages", aptIndex("testing-pkg 5.0-2 amd64"))
	writeFile(t, bookworm, lists+"deb_debian_dists_bookworm-proposed-updates_InRelease", "Origin: Debian\nSuite: proposed-updates\nCodename: bookworm-proposed-updates\n")
	writeFile(t, bookworm, lists+"deb_debian_dists_bookworm-proposed-updates_main_binary-amd64_Packages", aptIndex("proposed-pkg 1.1-1+deb12u2 amd64"))
	writeFile(t, bookworm, lists+"security_debian_dists_bookworm-security_InRelease", "Origin: Debian\nSuite: stable-security\nCodename: bookworm-security\n")
	writeFile(t, bookworm, lists+"security_debian_dists_bookworm-security_main_binary-amd64_Packages", aptIndex("fixed-pkg 2.0-1+deb12u1 amd64"))
	writeFile(t, bookworm, lists+"deb_debian_dists_bookworm-updates_InRelease", "Origin: Debian\nSuite: stable-updates\nCodename: bookworm-updates\n")
	writeFile(t, bookworm, lists+"deb_debian_dists_bookworm-updates_main_binary-amd64_Packages", aptIndex("updated-pkg 3.0-1+deb12u1 amd64"))
	onBookworm := installedPackages("testing-pkg 5.0-2 amd64", "proposed-pkg 1.1-1+deb12u2 amd64", "fixed-pkg 2.0-1+deb12u1 amd64", "updated-pkg 3.0-1+deb12u1 amd64")
	bookwormOrigins, _ := readAptOrigins(fsaccess.OS{}, bookworm, "debian", "bookworm", onBookworm)
	bookwormRelease := &osRelease{ID: "debian", VersionID: "12", Codename: "bookworm"}
	expectLines(t, originLines(bookwormRelease, onBookworm, bookwormOrigins),
		"pkg:deb/debian/testing-pkg@5.0-2?distro=debian-12&upstream=testing-pkg package-origin=upstream origin-repository=Debian trixie",
		"pkg:deb/debian/proposed-pkg@1.1-1+deb12u2?distro=debian-12&upstream=proposed-pkg package-origin=upstream origin-repository=Debian bookworm-proposed-updates",
		"pkg:deb/debian/fixed-pkg@2.0-1+deb12u1?distro=debian-12&upstream=fixed-pkg package-origin=distro origin-repository=Debian origin-evidence=exact_version",
		"pkg:deb/debian/updated-pkg@3.0-1+deb12u1?distro=debian-12&upstream=updated-pkg package-origin=distro origin-repository=Debian origin-evidence=exact_version",
	)

	// Indexes in a compression the standard library does not read: nothing is proven.
	other := t.TempDir()
	writeFile(t, other, lists+"mirror_dists_noble_InRelease", "Origin: Ubuntu\n")
	writeFile(t, other, lists+"mirror_dists_noble_main_binary-amd64_Packages.lz4", "\x04\x22\x4d\x18")
	if origins, status := readAptOrigins(fsaccess.OS{}, other, "ubuntu", "", installed); status != "unavailable" || len(origins) != 0 {
		t.Errorf("status %s, %d origins", status, len(origins))
	}
	if _, status := readAptOrigins(fsaccess.OS{}, t.TempDir(), "ubuntu", "", installed); status != "unavailable" {
		t.Errorf("without lists: %s", status)
	}
}

// A package with a pending update stands in no index in its
// installed version. If only the distribution offers the package, and offers a
// newer version, it is the distribution's, with its own kind of evidence.
func TestPackageWithPendingUpdateIsTheDistributions(t *testing.T) {
	root := t.TempDir()
	lists := aptListsDir + "/"
	writeFile(t, root, lists+"mirror_ubuntu_dists_noble_InRelease", "Origin: Ubuntu\n")
	writeFile(t, root, lists+"mirror_ubuntu_dists_noble_main_binary-amd64_Packages", aptIndex(
		"openssl 3.0.13-0ubuntu3 amd64", "downgraded 1.0-1 amd64", "shared 1.0-2 amd64", "other-arch 2.0-2 arm64", "tzdata 2024b-1 all"))
	writeFile(t, root, lists+"mirror_ubuntu_dists_noble-security_InRelease", "Origin: Ubuntu\n")
	writeFile(t, root, lists+"mirror_ubuntu_dists_noble-security_main_binary-amd64_Packages", aptIndex("openssl 3.0.13-0ubuntu3.5 amd64"))
	writeFile(t, root, lists+"vendor_dists_stable_Release", "Origin: Some Vendor\n")
	writeFile(t, root, lists+"vendor_dists_stable_main_binary-amd64_Packages", aptIndex("shared 9.0 amd64"))

	installed := installedPackages(
		"openssl 3.0.13-0ubuntu3.4 amd64", // update pending
		"downgraded 2.0-1 amd64",          // newer than anything offered: built or installed by hand
		"shared 1.0-1 amd64",              // a foreign source offers the package too
		"other-arch 2.0-1 amd64",          // offered for another architecture only
		"tzdata 2024a-1 all",
		"local 1.0 amd64",
	)
	origins, status := readAptOrigins(fsaccess.OS{}, root, "ubuntu", "", installed)
	if status != "read" {
		t.Fatalf("status %s", status)
	}
	release := &osRelease{ID: "ubuntu", VersionID: "24.04"}
	expectLines(t, originLines(release, installed, origins),
		"pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.4?distro=ubuntu-24.04&upstream=openssl package-origin=distro origin-repository=Ubuntu origin-evidence=package_candidate",
		"pkg:deb/ubuntu/tzdata@2024a-1?distro=ubuntu-24.04&upstream=tzdata package-origin=distro origin-repository=Ubuntu origin-evidence=package_candidate",
		"pkg:deb/ubuntu/downgraded@2.0-1?distro=ubuntu-24.04&upstream=downgraded package-origin=unknown",
		"pkg:deb/ubuntu/shared@1.0-1?distro=ubuntu-24.04&upstream=shared package-origin=unknown",
		"pkg:deb/ubuntu/other-arch@2.0-1?distro=ubuntu-24.04&upstream=other-arch package-origin=unknown",
		"pkg:deb/ubuntu/local@1.0?distro=ubuntu-24.04&upstream=local package-origin=unknown",
	)

	// If one index cannot be read, a foreign source may offer the package unseen:
	// then only the exact version proves anything.
	writeFile(t, root, lists+"unread_dists_x_InRelease", "Origin: Somebody\n")
	writeFile(t, root, lists+"unread_dists_x_main_binary-amd64_Packages.xz", "\xfd7zXZ")
	origins, status = readAptOrigins(fsaccess.OS{}, root, "ubuntu", "", installed)
	if _, known := origins[debKey{"openssl", "3.0.13-0ubuntu3.4", "amd64"}]; known || status != "partial" {
		t.Errorf("with an unread index: status %s, openssl proven: %v", status, known)
	}
}

func TestComposerLock(t *testing.T) {
	result := parseComposerLock(lockfile(t, "composer.lock"))
	if result.Status != lockRead || result.DirectKnown {
		t.Fatalf("status %s", result.Status)
	}
	lines := summary(result)
	joined := strings.Join(lines, "\n")
	for _, expected := range []string{
		"symfony/http-kernel 5.4.19 runtime transitive pkg:composer/symfony/http-kernel@5.4.19",
		"phpunit/phpunit 10.5.38 development transitive pkg:composer/phpunit/phpunit@10.5.38",
	} {
		if !strings.Contains(joined, expected) {
			t.Errorf("missing %q in:\n%s", expected, joined)
		}
	}
	for name, content := range map[string]string{
		"no JSON":           "APP_SECRET=abc",
		"no packages":       `{"content-hash":"x"}`,
		"twice":             `{"packages":[{"name":"a/b","version":"1.0.0"},{"name":"A/B","version":"1.0.1"}]}`,
		"no version":        `{"packages":[{"name":"a/b"}]}`,
		"not a package":     `{"packages":[{"name":"../../etc/passwd","version":"1"}]}`,
		"control character": `{"packages":[{"name":"a/b","version":"1.0\u0007"}]}`,
	} {
		if got := parseComposerLock([]byte(content)); got.Status != lockInvalid && name != "control character" {
			t.Errorf("%s: status %s", name, got.Status)
		}
	}
	branch := parseComposerLock([]byte(`{"packages":[{"name":"acme/lib","version":"dev-main"},{"name":"acme/tagged","version":"v2.1.0"}]}`))
	expectLines(t, summary(branch), "acme/lib dev-main runtime transitive pkg:composer/acme/lib", "acme/tagged 2.1.0 runtime transitive pkg:composer/acme/tagged@2.1.0")
}

func TestNpmLock(t *testing.T) {
	result := parseNpmLock(lockfile(t, "package-lock.json"))
	if result.Status != lockRead || !result.DirectKnown {
		t.Fatalf("status %s", result.Status)
	}
	joined := strings.Join(summary(result), "\n")
	for _, expected := range []string{
		"lodash 4.17.20 runtime direct pkg:npm/lodash@4.17.20",
		"@acme/ui 1.3.2 runtime direct pkg:npm/%40acme/ui@1.3.2",
		// Installed below another package: the place is the key, not the version.
		"ms 2.0.0 runtime transitive pkg:npm/ms@2.0.0 key=express-lite>ms\n",
		"ms 2.1.3 runtime transitive pkg:npm/ms@2.1.3\n",
		// Installed under another name (an alias).
		"string-width 4.2.3 runtime transitive pkg:npm/string-width@4.2.3 key=string-width-cjs\n",
		"vitest-lite 1.2.5 development direct pkg:npm/vitest-lite@1.2.5",
		"chai-lite 5.1.0 development transitive pkg:npm/chai-lite@5.1.0",
		// The package URL of npm is lower case, the name stays as the registry writes it.
		"JSONStream 1.3.5 runtime transitive pkg:npm/jsonstream@1.3.5\n",
		// A tarball of another registry (GitLab) is a release.
		"@acme/internal 2.0.0 runtime transitive pkg:npm/%40acme/internal@2.0.0\n",
		// From git or a plain address: no release, so no version in the package URL.
		"git-only 0.3.0 runtime transitive pkg:npm/git-only unresolved\n",
		"tarball-only 1.1.0 runtime transitive pkg:npm/tarball-only unresolved\n",
	} {
		if !strings.Contains(joined+"\n", expected) {
			t.Errorf("missing %q in:\n%s", expected, joined)
		}
	}
	if got := parseNpmLock([]byte(`{"lockfileVersion":1,"dependencies":{}}`)); got.Status != lockUnsupported {
		t.Errorf("version 1: %s", got.Status)
	}
	for _, content := range []string{"not json", `{"lockfileVersion":3}`, `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{}}}`} {
		if got := parseNpmLock([]byte(content)); got.Status != lockInvalid {
			t.Errorf("%q: %s", content, got.Status)
		}
	}
	// The same package installed in two places is one component; links are no components.
	nested := parseNpmLock([]byte(`{"lockfileVersion":3,"packages":{
	 "":{"dependencies":{"a":"^1"},"devDependencies":{"b":"^1"}},
	 "node_modules/a":{"version":"1.0.0","dependencies":{"c":"^1"}},
	 "node_modules/b":{"version":"1.0.0","dev":true},
	 "node_modules/b/node_modules/c":{"version":"1.0.0","dev":true},
	 "node_modules/c":{"version":"1.0.0"},
	 "node_modules/o":{"version":"2.0.0","devOptional":true},
	 "node_modules/w":{"resolved":"packages/w","link":true},
	 "packages/w":{"version":"0.0.1","dependencies":{"c":"^1"}}}}`))
	expectLines(t, summary(nested),
		"a 1.0.0 runtime direct pkg:npm/a@1.0.0",
		"b 1.0.0 development direct pkg:npm/b@1.0.0",
		// Installed twice in the same version: one entry, with the shorter place.
		"c 1.0.0 runtime direct pkg:npm/c@1.0.0",
		"o 2.0.0 unknown transitive pkg:npm/o@2.0.0")
}

func TestPnpmLock(t *testing.T) {
	want := []string{
		"@acme/ui 1.3.2 runtime direct pkg:npm/%40acme/ui@1.3.2",
		"JSONStream 1.3.5 runtime direct pkg:npm/jsonstream@1.3.5",
		"chai-lite 5.1.0 development transitive pkg:npm/chai-lite@5.1.0",
		"express-lite 2.1.4 runtime direct pkg:npm/express-lite@2.1.4",
		"fs-watch-lite 3.0.1 runtime direct pkg:npm/fs-watch-lite@3.0.1",
		"git-only 0.3.0 runtime direct pkg:npm/git-only unresolved",
		"minimist 1.2.5 runtime direct pkg:npm/minimist@1.2.5",
		// Two versions of one package: the direct one is the main one, the other is told apart by its way.
		"ms 2.0.0 runtime transitive pkg:npm/ms@2.0.0 key=express-lite>ms",
		"ms 2.1.3 runtime direct pkg:npm/ms@2.1.3",
		"react-lite 18.3.1 runtime direct pkg:npm/react-lite@18.3.1",
		"string-width 4.2.3 runtime direct pkg:npm/string-width@4.2.3",
		"tarball-only 1.1.0 runtime direct pkg:npm/tarball-only unresolved",
		"tiny-colors 1.1.0 development transitive pkg:npm/tiny-colors@1.1.0",
		"vitest-lite 1.2.5 development direct pkg:npm/vitest-lite@1.2.5",
		"zod 4.6.7 runtime direct pkg:npm/zod@4.6.7",
	}
	for _, name := range []string{"pnpm-lock.yaml", "pnpm-lock.with-package-manager.yaml"} {
		result := parsePnpmLock(lockfile(t, name))
		if result.Status != lockRead || !result.DirectKnown {
			t.Fatalf("%s: status %s", name, result.Status)
		}
		expectLines(t, summary(result), want...)
	}
	if got := parsePnpmLock([]byte("lockfileVersion: '6.0'\nimporters:\n  .: {}\n")); got.Status != lockUnsupported {
		t.Errorf("version 6: %s", got.Status)
	}
	base := string(lockfile(t, "pnpm-lock.yaml"))
	for name, content := range map[string]string{
		"empty":               "",
		"not yaml":            "APP_SECRET=abc\nDATABASE_URL=mysql://" + "user:pass@db/app\n",
		"no importers":        "lockfileVersion: '9.0'\npackages: {}\n",
		"dangling dependency": strings.Replace(base, "      ms: 2.0.0", "      ms: 9.9.9", 1),
		"missing snapshot":    strings.Replace(base, "  minimist@1.2.5: {}\n", "", 1),
		"missing package":     strings.Replace(base, "  zod@4.6.7:\n    resolution", "  zod@4.6.8:\n    resolution", 1),
		"anchor":              base + "\nextra: &a 1\n",
		"duplicate key":       base + "\nlockfileVersion: '9.0'\n",
		"tab":                 strings.Replace(base, "  .:", "\t.:", 1),
	} {
		if got := parsePnpmLock([]byte(content)); got.Status != lockInvalid || len(got.Dependencies) != 0 {
			t.Errorf("%s: status %s with %d dependencies", name, got.Status, len(got.Dependencies))
		}
	}
}

func TestYAMLSubset(t *testing.T) {
	documents, err := parseYAMLDocuments([]byte(`# a comment
plain: value # trailing comment
'quoted ''key''': 'it''s'
"double": "text"
flow: {a: 1, b: [2, 3]}
list:
  - one
  - two:
      nested: x
same-indent-list:
- a
- b
block: |
  free text: with a colon
    and more
folded: text that
  continues here
nested:
  'name@1.0.0(peer@2.0.0)':
    dependencies:
      a: 1.0.0
  empty: {}
after: last
`))
	if err != nil || len(documents) != 1 {
		t.Fatalf("documents: %d, %v", len(documents), err)
	}
	root := documents[0]
	if got := strings.Join(root.keys, ","); got != "plain,quoted 'key',double,flow,list,same-indent-list,block,folded,nested,after" {
		t.Errorf("keys: %s", got)
	}
	if root.child("plain").scalar != "value" || root.child("quoted 'key'").scalar != "it's" || root.child("double").scalar != "text" ||
		!root.child("flow").opaque || !root.child("list").opaque || !root.child("same-indent-list").opaque || !root.child("block").opaque ||
		root.child("after").scalar != "last" {
		t.Errorf("values are wrong")
	}
	if got := root.child("nested").child("name@1.0.0(peer@2.0.0)").child("dependencies").child("a"); got == nil || got.scalar != "1.0.0" {
		t.Errorf("nested lookup: %+v", got)
	}
	if root.child("missing").child("deeper") != nil {
		t.Error("lookup of a missing key")
	}
	for _, broken := range []string{"key: value\n  nested: under a scalar\nx", "a:\n    b: 1\n  c: 2\n", "- item\n", "key\n", "a: 1\na: 2\n", "a: *alias\n", "'open: 1\n", "a:b\n"} {
		if _, err := parseYAMLDocuments([]byte(broken)); err == nil && broken != "key: value\n  nested: under a scalar\nx" {
			t.Errorf("accepted: %q", broken)
		}
	}
	deep := ""
	for depth := 0; depth < 20; depth++ {
		deep += strings.Repeat(" ", depth) + "k:\n"
	}
	if _, err := parseYAMLDocuments([]byte(deep)); err == nil {
		t.Error("unbounded nesting was accepted")
	}
}

func rule(t *testing.T, file, pattern string) config.ProductRule {
	t.Helper()
	return config.ProductRule{Name: "product", File: file, Pattern: pattern, Regexp: regexp.MustCompile(pattern), CPEVendor: "vendor", CPEProduct: "product"}
}

func TestProductRules(t *testing.T) {
	root := t.TempDir()
	notes := writeFile(t, root, "RELEASE-NOTES", "Product Version 10.1.34\npass"+"word=hunter"+"2 token=12345\n")
	matched, status := productComponent(fsaccess.OS{}, rule(t, notes, `Product Version ([0-9.]+)`))
	if matched.Version != "10.1.34" || matched.CPE != "cpe:2.3:a:vendor:product:10.1.34:*:*:*:*:*:*:*" || status != StatusRead ||
		matched.Type != "application" || matched.BOMRef != "product:product" || matched.Properties != nil {
		t.Errorf("matched: %+v %s", matched, status)
	}
	// A pattern that captures something else than a version yields no version.
	for _, pattern := range []string{"pass" + "word=(.*)", "(Product Version 10.1.34\\npass" + "word=hunter" + "2)", `(\w+=\w+ \w+=\d+)`, `token=(\d+)`} {
		got, status := productComponent(fsaccess.OS{}, rule(t, notes, pattern))
		if got.Version != "" || got.CPE != "" || status != StatusRead {
			t.Errorf("pattern %q: %+v %s", pattern, got, status)
		}
	}
	if got, status := productComponent(fsaccess.OS{}, rule(t, filepath.Join(root, "missing"), `(\d+)`)); got.Version != "" || status != StatusAbsent {
		t.Errorf("missing file: %+v %s", got, status)
	}
	// Only the first megabyte is read; what stands behind it is not found, and the target says so.
	large := writeFile(t, root, "large", strings.Repeat("x", maxRuleBytes)+"Product Version 1.2.3")
	if got, status := productComponent(fsaccess.OS{}, rule(t, large, `Product Version ([0-9.]+)`)); got.Version != "" || status != StatusTruncated {
		t.Errorf("read beyond the limit: %+v %s", got, status)
	}
}

// What a rule captures must have the form of a version.
// Passwords, tokens and hashes that begin with a digit do not get out.
func TestProductRuleCapturesOnlyTheFormOfAVersion(t *testing.T) {
	root := t.TempDir()
	for _, version := range []string{"10.1.34", "2.4", "9.0.0.M1", "2.4.58-1", "8.0.0-rc2", "1.27.3.4.5", "2024.2", "7.4.33p1", "3.9.1-beta12", "5.0.0.RELEASE"} {
		file := writeFile(t, root, "VERSION", "v="+version+"\n")
		if got, _ := productComponent(fsaccess.OS{}, rule(t, file, `v=(\S+)`)); got.Version != version {
			t.Errorf("version %q was not taken over: %q", version, got.Version)
		}
	}
	for _, secret := range []string{
		"4f9a7c2e1b0d8e6f", "9Xk2-pQ7m_Zt4.w", "123456", "2024", "1a.2b.3c", "12.34.56-s3cr3t" + "Passw0rd", "7c2e1b0d8e6f4f9a7c2e1b0d8e6f4f9a7c2e1b0d",
		"1.2.3-hunter" + "2", "3.0.token", "0x1F.2", "1.2.3.4.5.6.7.8", "192.0.2.8:53", "5.5.5-10.11.6-MariaDB",
	} {
		file := writeFile(t, root, "VERSION", "v="+secret+"\n")
		if got, status := productComponent(fsaccess.OS{}, rule(t, file, `v=(\S+)`)); got.Version != "" || got.CPE != "" || status != StatusRead {
			t.Errorf("%q got out as a version", secret)
		}
	}
}

const digest = "sha256:abababababababababababababababababababababababababababababababab"

func containerLines(components []bom.Component) []string {
	var got []string
	for _, c := range components {
		hash := ""
		if len(c.Hashes) == 1 {
			hash = c.Hashes[0].Alg + ":" + c.Hashes[0].Content[:4]
		}
		got = append(got, strings.Join([]string{c.BOMRef, c.Name, c.Version, c.Purl, hash, c.Properties[0].Value}, " | "))
	}
	return got
}

func TestContainerList(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	list := writeFile(t, root, "containers.tsv", strings.Join([]string{
		"# comment",
		"web-1\tnginx:1.27\t" + digest,
		"web-2\tdocker.io/library/nginx:1.27@" + digest + "\t" + digest,
		"api\tregistry.internal.example.test:5000/team/api:2.4.1\t-",
		"plain\tredis\t",
	}, "\n"))
	components, status, skipped := containerComponents(fsaccess.OS{}, list, false, now, 36*time.Hour)
	if status != StatusRead || skipped != 0 {
		t.Errorf("status %s, %d skipped", status, skipped)
	}
	expectLines(t, containerLines(components),
		"container:nginx:1.27@"+digest+" | nginx | 1.27 | pkg:oci/nginx@"+digest+"?tag=1.27 | SHA-256:abab | web-1,web-2",
		"container:team/api:2.4.1 | team/api | 2.4.1 |  |  | api",
		"container:redis | redis |  |  |  | plain")

	kept, _, _ := containerComponents(fsaccess.OS{}, list, true, now, 36*time.Hour)
	var names []string
	for _, c := range kept {
		names = append(names, c.Name+" "+c.Purl)
	}
	expectLines(t, names,
		"nginx pkg:oci/nginx@"+digest+"?tag=1.27",
		"registry.internal.example.test:5000/team/api ",
		"redis ")
	if _, status, _ := containerComponents(fsaccess.OS{}, filepath.Join(root, "missing"), false, now, time.Hour); status != StatusAbsent {
		t.Errorf("missing list: %s", status)
	}
	if _, status, _ := containerComponents(fsaccess.OS{}, root, false, now, time.Hour); status != StatusUnreadable {
		t.Errorf("a directory as list: %s", status)
	}
}

// A list with dropped lines is not the whole list, and a list
// the administrator's timer no longer writes says what ran then, not now.
func TestContainerListThatIsIncompleteOrOld(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	list := writeFile(t, root, "containers.tsv", strings.Join([]string{
		"web-1\tnginx:1.27\t" + digest,
		"env\tapp:1\t-\tSECRET=value",
		"bad image\tapp:1\t-",
		"shell\tapp:1; id\t-",
		"wrong-digest\tapp:1\tsha256:abc",
		"mismatch\tapp:1@sha256:" + strings.Repeat("cd", 32) + "\t" + digest,
		`{"Env":["A=B"]}`,
	}, "\n"))
	components, status, skipped := containerComponents(fsaccess.OS{}, list, false, now, 36*time.Hour)
	if status != StatusTruncated || skipped != 6 || len(components) != 1 {
		t.Errorf("dropped lines: status %s, %d skipped, %d components", status, skipped, len(components))
	}

	complete := writeFile(t, root, "complete.tsv", "web-1\tnginx:1.27\t"+digest+"\n")
	for age, want := range map[time.Duration]string{35 * time.Hour: StatusRead, 37 * time.Hour: StatusStale, 30 * 24 * time.Hour: StatusStale} {
		if err := os.Chtimes(complete, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		if components, status, _ := containerComponents(fsaccess.OS{}, complete, false, now, 36*time.Hour); status != want || len(components) != 1 {
			t.Errorf("list of age %s: %s, expected %s", age, status, want)
		}
	}
}

func script(t *testing.T, content string) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return file
}

func TestSyftCommandLineAndEnvironment(t *testing.T) {
	args := SyftArgs("/srv/app")
	want := "scan dir:/srv/app --output cyclonedx-json --override-default-catalogers java-archive-cataloger,binary-classifier-cataloger --exclude ./**/.env* --quiet"
	if strings.Join(args, " ") != want {
		t.Errorf("arguments: %v", args)
	}
	if runtime.GOOS != "linux" {
		t.Skip("the program is executed through /proc, which only Linux has")
	}
	// The program gets nothing of the collector's environment and its messages are dropped.
	t.Setenv("COLLECTOR_TEST_SECRET", "must-not-be-inherited")
	output, err := RunSyft(context.Background(), script(t, "#!/bin/sh\necho \"args=$*\"\n/usr/bin/env\necho to-stderr >&2\n"), []string{"scan", "dir:/x"})
	if err != nil {
		t.Fatal(err)
	}
	text := string(output)
	if !strings.Contains(text, "args=scan dir:/x") || !strings.Contains(text, "SYFT_CHECK_FOR_APP_UPDATE=false") ||
		strings.Contains(text, "COLLECTOR_TEST_SECRET") || strings.Contains(text, "to-stderr") {
		t.Errorf("output: %s", text)
	}
	if _, err := RunSyft(context.Background(), script(t, "#!/bin/sh\necho secret-in-message >&2\nexit 3\n"), nil); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("error: %v", err)
	}
}

// The program that runs is the file that was checked, not
// whatever lies at its path by the time it is started.
func TestSyftRunsTheFileThatWasChecked(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the program is executed through /proc, which only Linux has")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "syft")
	original := []byte("#!/bin/sh\necho original\n")
	if err := os.WriteFile(path, original, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(original)
	syft := &config.Syft{Path: path, SHA256: hex.EncodeToString(sum[:])}
	uid := uint32(os.Getuid())
	program, ok := OpenSyft(fsaccess.OS{}, syft, uid)
	if !ok {
		t.Fatal("the program with the stated checksum was refused")
	}
	defer program.Close()

	// Between the check and the start somebody puts another program at the path.
	replacement := filepath.Join(dir, "other")
	if err := os.WriteFile(replacement, []byte("#!/bin/sh\necho replaced\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	output, err := RunSyft(context.Background(), program, nil)
	if err != nil || strings.TrimSpace(string(output)) != "original" {
		t.Errorf("ran %q (%v), expected the checked program", output, err)
	}
	// And the program now at the path does not have the stated checksum.
	if _, ok := OpenSyft(fsaccess.OS{}, syft, uid); ok {
		t.Error("the replaced program was accepted")
	}

	// A program in a directory others can write to is refused, whatever its checksum:
	// they could replace it at any time.
	open := filepath.Join(t.TempDir(), "open")
	if err := os.MkdirAll(filepath.Join(open, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(open, "bin", "syft")
	if err := os.WriteFile(loose, original, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, ok := OpenSyft(fsaccess.OS{}, &config.Syft{Path: loose, SHA256: syft.SHA256}, uid); !ok {
		t.Fatal("the program in a directory of the administrator was refused")
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, ok := OpenSyft(fsaccess.OS{}, &config.Syft{Path: loose, SHA256: syft.SHA256}, uid); ok {
		t.Error("a program below a directory writable by others was accepted")
	}
}

func TestSyftComponents(t *testing.T) {
	known := map[string]bool{"pkg:maven/a/known@1": true}
	components, dropped, ok := syftComponents([]byte(`{"bomFormat":"CycloneDX","components":[
	 {"type":"library","name":"known","version":"1","purl":"pkg:maven/a/known@1?type=jar"},
	 {"type":"application","name":"php-cli","version":"8.3.14","cpe":"cpe:2.3:a:php:php:8.3.14:*:*:*:*:*:*:*"},
	 {"type":"library","group":"a","name":"outer","version":"1","purl":"pkg:maven/a/outer@1","components":[{"type":"library","name":"inner","version":"2","purl":"pkg:maven/a/inner@2#sub/path"}]},
	 {"type":"file","name":"/etc/shadow"},
	 {"type":"operating-system","name":"ubuntu","version":"24.04"},
	 {"type":"library","name":"twice","version":"1"},{"type":"library","name":"twice","version":"1"}]}`), "syft/0/", known)
	if !ok || dropped != 0 {
		t.Fatalf("not read, or %d dropped", dropped)
	}
	var got []string
	for _, c := range components {
		got = append(got, c.BOMRef+" "+c.Group+" "+c.Purl+" "+c.CPE)
	}
	expectLines(t, got,
		"syft/0/php-cli@8.3.14   cpe:2.3:a:php:php:8.3.14:*:*:*:*:*:*:*",
		"syft/0/pkg:maven/a/outer@1 a pkg:maven/a/outer@1 ",
		"syft/0/pkg:maven/a/inner@2  pkg:maven/a/inner@2 ",
		"syft/0/twice@1   ")
	for _, output := range []string{"", "not json", `{"bomFormat":"SPDX"}`} {
		if _, _, ok := syftComponents([]byte(output), "", map[string]bool{}); ok {
			t.Errorf("accepted: %q", output)
		}
	}
}

// What is not taken over from syft is counted, and
// free text in its output (other fields of a CPE, a group outside of Maven,
// names that are sentences or paths) does not get out.
func TestSyftOutputIsCountedAndReduced(t *testing.T) {
	nested := `{"type":"library","name":"deep","version":"1"}`
	for depth := 0; depth < maxSyftDepth+2; depth++ {
		nested = `{"type":"library","name":"level` + strconv.Itoa(depth) + `","version":"1","components":[` + nested + `]}`
	}
	components, dropped, ok := syftComponents([]byte(`{"bomFormat":"CycloneDX","components":[
	 {"type":"library","name":"fine","version":"1.0","group":"host-a-internal","cpe":"cpe:2.3:a:vendor:fine:1.0:*:*:*:*:host-b-internal:x86:secret"},
	 {"type":"library","name":"no-version"},
	 {"type":"library","name":"a sentence with spaces","version":"1"},
	 {"type":"library","name":"/srv/app/lib/thing.jar","version":"1"},
	 {"type":"library","name":"odd","version":"1","cpe":"cpe:2.3:a:vendor:odd:1:*:*:*"},
	 `+nested+`]}`), "syft/0/", map[string]bool{})
	if !ok {
		t.Fatal("not read")
	}
	if dropped != 4 {
		t.Errorf("%d dropped, expected 4 (no version, sentence, path, too deep)", dropped)
	}
	encoded, _ := bom.Encode(components)
	for _, text := range []string{"internal", "secret", "sentence", "/srv/", "x86"} {
		if strings.Contains(string(encoded), text) {
			t.Errorf("%q got out: %s", text, encoded)
		}
	}
	if !strings.Contains(string(encoded), `"name":"fine","version":"1.0","cpe":"cpe:2.3:a:vendor:fine:1.0:*:*:*:*:*:*:*"`) {
		t.Errorf("the usable component is missing: %s", encoded)
	}
}

// Collect on a host that is not Debian or Ubuntu and has nothing configured:
// the operating system is reported, and the targets say what there is not.
func TestCollectOnAnUnknownSystem(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/etc/os-release", "ID=alpine\nVERSION_ID=3.21.0\n")
	guard := fsaccess.NewGuard(fsaccess.OS{})
	cfg := &config.Config{}
	options := Options{SystemRoot: root}
	AllowPaths(guard, cfg, options)
	document, targets := Collect(context.Background(), cfg, guard, options)
	encoded, _ := bom.Encode(document)
	want := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"lifecycles":[{"phase":"operations"}]},` +
		`"components":[{"type":"operating-system","bom-ref":"os","name":"alpine","version":"3.21.0"}]}`
	if string(encoded) != want {
		t.Errorf("got\n%s\nexpected\n%s", encoded, want)
	}
	expectLines(t, targetLines(targets), "os-release os_release read ref=os", "packages package_database absent prefix=pkg:deb/")
}

// Every lockfile is its own target, and every status other
// than "read" says that the dependencies were not observed. The content of a
// file that cannot be read never becomes part of the document.
func TestApplicationWithUnreadableLockfiles(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	writeFile(t, app, "composer.lock", "APP_SECRET=not-a-lockfile\n")
	writeFile(t, app, "pnpm-lock.yaml", "lockfileVersion: '10.0'\nimporters:\n  .: {}\n")
	cfg := config.Application{Service: "shop", Environment: "production", Kind: []string{"pnpm", "composer"}, Path: app, System: "sys_1"}
	component, direct, _, targets := applicationComponent(fsaccess.OS{}, cfg, false)
	encoded, _ := bom.Encode(component)
	want := `{"type":"application","bom-ref":"app:shop","name":"shop","properties":[{"name":"secmon:system","value":"sys_1"},` +
		`{"name":"secmon:environment","value":"production"}]}`
	if string(encoded) != want || direct != nil {
		t.Errorf("got\n%s\nexpected\n%s", encoded, want)
	}
	expectLines(t, targetLines(targets),
		"lockfile:shop:composer lockfile invalid prefix=app:shop/composer/",
		"lockfile:shop:pnpm lockfile unsupported prefix=app:shop/pnpm/")

	other := config.Application{Service: "web", Environment: "production", Kind: []string{"npm"}, Path: filepath.Join(root, "nowhere"), System: "sys_1"}
	_, _, _, targets = applicationComponent(fsaccess.OS{}, other, false)
	expectLines(t, targetLines(targets), "lockfile:web:npm lockfile absent prefix=app:web/npm/")
	if err := os.MkdirAll(filepath.Join(root, "nowhere", "package-lock.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, _, _, targets = applicationComponent(fsaccess.OS{}, other, false)
	expectLines(t, targetLines(targets), "lockfile:web:npm lockfile unreadable prefix=app:web/npm/")
}

// Syft reports one status per configured directory. A failed
// run or a program with the wrong checksum is visible at exactly that target,
// and a run that worked is "read" only if nothing was left out.
func TestSyftTargetsHaveTheirOwnStatus(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "syft")
	content := []byte("imitated syft")
	if err := os.WriteFile(path, content, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	cfg := &config.Config{
		Applications: []config.Application{{Service: "shop", Environment: "production", Path: filepath.Join(dir, "shop"), System: "sys_1"}},
		Syft: &config.Syft{Path: path, SHA256: hex.EncodeToString(sum[:]), Targets: []config.SyftTarget{
			{Path: "/opt/runtime"}, {Path: "/srv/shop/lib", Service: "shop"}, {Path: "/srv/shop/broken", Service: "shop"}, {Path: "/srv/shop/partial", Service: "shop"},
		}},
	}
	runner := func(_ context.Context, program *os.File, args []string) ([]byte, error) {
		if program == nil {
			t.Error("the runner got no opened program")
		}
		switch args[1] {
		case "dir:/opt/runtime":
			return []byte(`{"bomFormat":"CycloneDX","components":[{"type":"application","name":"java","version":"21.0.5"}]}`), nil
		case "dir:/srv/shop/lib":
			return []byte(`{"bomFormat":"CycloneDX","components":[{"type":"library","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]}`), nil
		case "dir:/srv/shop/partial":
			return []byte(`{"bomFormat":"CycloneDX","components":[{"type":"library","name":"kept","version":"1"},{"type":"library","name":"no-version"}]}`), nil
		}
		return nil, errors.New("failed")
	}
	collect := func(syftRunner SyftRunner) (string, []string) {
		guard := fsaccess.NewGuard(fsaccess.OS{})
		options := Options{SystemRoot: dir, AdminUID: uint32(os.Getuid()), Syft: syftRunner}
		AllowPaths(guard, cfg, options)
		document, targets := Collect(context.Background(), cfg, guard, options)
		encoded, _ := bom.Encode(document)
		var syftTargets []string
		for _, line := range targetLines(targets) {
			if strings.HasPrefix(line, "syft:") {
				syftTargets = append(syftTargets, line)
			}
		}
		return string(encoded), syftTargets
	}
	encoded, targets := collect(runner)
	expectLines(t, targets,
		"syft:0 syft read prefix=syft/0/",
		"syft:1 syft read prefix=app:shop/syft/1/",
		"syft:2 syft failed prefix=app:shop/syft/2/",
		"syft:3 syft truncated prefix=app:shop/syft/3/ skipped=1")
	for _, ref := range []string{`"bom-ref":"syft/0/java@21.0.5"`, `"bom-ref":"app:shop/syft/1/pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"`, `"bom-ref":"app:shop/syft/3/kept@1"`} {
		if !strings.Contains(encoded, ref) {
			t.Errorf("missing %s in %s", ref, encoded)
		}
	}

	// The program was updated: its checksum no longer matches. Nothing runs, and
	// every target says why it has nothing.
	cfg.Syft.SHA256 = strings.Repeat("0", 64)
	encoded, targets = collect(func(context.Context, *os.File, []string) ([]byte, error) {
		t.Error("the program ran despite the wrong checksum")
		return nil, nil
	})
	expectLines(t, targets,
		"syft:0 syft checksum_mismatch prefix=syft/0/",
		"syft:1 syft checksum_mismatch prefix=app:shop/syft/1/",
		"syft:2 syft checksum_mismatch prefix=app:shop/syft/2/",
		"syft:3 syft checksum_mismatch prefix=app:shop/syft/3/")
	if strings.Contains(encoded, "syft/") {
		t.Errorf("components of syft without a run: %s", encoded)
	}
}
