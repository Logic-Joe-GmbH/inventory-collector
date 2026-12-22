package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

// cmsHost is the imitated server with installations of WordPress and Shopware and the discovery
// set up, around them bait: wp-config.php, markers in every part of a header and in Update URI,
// plugins linked out of the installation, a header file of a refused name, a header beyond 8 KiB,
// a broken manifest.xml and one with an entity.
type cmsHost struct {
	*testhost.Host
	at     func(string) string
	marker func(string) string
	bait   func(path, content string)
}

func buildCMSHost(t *testing.T) *cmsHost {
	t.Helper()
	host := testhost.Build(t, "https://ingest.example.test")
	h := &cmsHost{Host: host}
	h.at = func(path string) string { return filepath.Join(host.Root, path) }
	h.marker = func(name string) string {
		value := "BAIT-cms-" + name + "-5e1a"
		host.Markers = append(host.Markers, value)
		return value
	}
	h.bait = func(path, content string) {
		writeFile(t, h.at(path), content)
		host.BaitPaths = append(host.BaitPaths, h.at(path))
	}
	dir := filepath.Join(filepath.Dir(host.ConfigPath), "discovery")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	host.Config["discovery_dir"] = dir
	host.WriteConfig(t)
	return h
}

func header(lines ...string) string {
	return "<?php\n/**\n * " + strings.Join(lines, "\n * ") + "\n */\n"
}

// The discovery reads the headers of extensions and lets out only names, versions and classes:
// wp-config.php and files of refused names are never opened, nothing of a header but the version
// and the class of Update URI gets out, links out of the installation are not followed and make
// the target partial, a header beyond 8 KiB is not found, a broken or entity-laden manifest.xml
// reports the app by its folder without version.
func TestBaitCMSExtensionsGiveOutOnlyNamesAndVersions(t *testing.T) {
	h := buildCMSHost(t)
	press := "/var/www/press"
	writeFile(t, h.at(press+"/wp-includes/version.php"), "<?php\n$wp_version = '7.2';\n")
	h.bait(press+"/wp-config.php", "<?php\ndefine( 'DB_PASSWORD', '"+h.marker("wp-config")+"' );\n")
	writeFile(t, h.at(press+"/wp-content/plugins/marked/marked.php"), header(
		"Plugin Name: "+h.marker("plugin-name"),
		"Description: "+h.marker("description"),
		"Author: "+h.marker("author"),
		"Author URI: https://"+h.marker("author-uri")+".example.test/",
		"Version: 2.1.0",
		"Update URI: https://"+h.marker("update-uri")+".example.test/marked/",
	)+"// "+h.marker("comment")+"\n")
	// A header file of a refused name: never opened, the plugin reported without version.
	h.bait(press+"/wp-content/plugins/secrets-vault/secrets-vault.php", header("Plugin Name: "+h.marker("refused"), "Version: 9.9.9"))
	// A header beyond 8 KiB is not found, as WordPress does not find it.
	writeFile(t, h.at(press+"/wp-content/plugins/late/late.php"),
		"<?php\n/* "+strings.Repeat("x", 9000)+" */\n"+header("Plugin Name: Late", "Version: 3.0.0"))
	writeFile(t, h.at(press+"/wp-content/themes/plain/style.css"), "/*\nTheme Name: "+h.marker("theme-name")+"\nVersion: 1.4\nUpdate URI: false\n*/\n")
	h.bait(press+"/wp-content/uploads/2026/12/shell.php", header("Plugin Name: "+h.marker("upload"), "Version: 6.6.6"))

	// plugins as a link out of the installation: not followed, the target partial.
	linked := "/var/www/linked"
	writeFile(t, h.at(linked+"/wp-includes/version.php"), "<?php\n$wp_version = '7.1.4';\n")
	writeFile(t, h.at(linked+"/wp-content/themes/basic/style.css"), "/*\nTheme Name: Basic\nVersion: 1.0\n*/\n")
	h.bait("/data/elsewhere/plugins/hidden/hidden.php", header("Plugin Name: "+h.marker("outside"), "Version: 1.0.0"))
	if err := os.Symlink("../../../../data/elsewhere/plugins", h.at(linked+"/wp-content/plugins")); err != nil {
		t.Fatal(err)
	}

	// Shopware: a plugin with a marker in composer.json, a broken manifest.xml, an entity.
	shop := "/var/www/store"
	writeFile(t, h.at(shop+"/composer.lock"), `{"packages":[{"name":"shopware/core","version":"6.7.16","type":"symfony-bundle"}],"packages-dev":[]}`)
	writeFile(t, h.at(shop+"/custom/plugins/AcmeOne/composer.json"), `{"name":"acme/one","type":"shopware-platform-plugin","version":"1.2.0","description":"`+h.marker("composer-description")+`","extra":{"shopware-plugin-class":"Acme\\One\\AcmeOne","label":{"de-DE":"`+h.marker("label")+`"}}}`)
	writeFile(t, h.at(shop+"/custom/apps/Broken/manifest.xml"), "<?xml version=\"1.0\"?>\n<manifest><meta><name>Broken</name><version>1.0.0</version>")
	writeFile(t, h.at(shop+"/custom/apps/Entity/manifest.xml"), "<?xml version=\"1.0\"?>\n<!DOCTYPE manifest [<!ENTITY mark \""+h.marker("entity")+"\">]>\n<manifest><meta><name>&mark;</name><version>2.0.0</version></meta></manifest>\n")

	discover := newInvocation(h.Host, nil, "discover")
	if code := activate(discover.env); code != exitOK {
		t.Fatalf("discover failed with %d: %s", code, discover.stderr)
	}
	printed := newInvocation(h.Host, nil, "print")
	if code := Run(printed.env); code != exitOK {
		t.Fatalf("print failed with %d: %s", code, printed.stderr)
	}
	for _, run := range []invocation{discover, printed} {
		assertNoBaitOpened(t, h.Host, run.files)
		assertNoMarker(t, h.Host, "the output", run.stdout.Bytes())
		assertNoMarker(t, h.Host, "the messages", run.stderr.Bytes())
	}
	for _, path := range append(append([]string(nil), discover.files.open...), discover.files.list...) {
		if strings.Contains(path, "wp-config") || strings.Contains(path, "/uploads") || strings.Contains(path, "/data/elsewhere") {
			t.Errorf("opened or listed %s", path)
		}
	}
	// The list and the files of the discovery hold no marker and no path either.
	_ = filepath.Walk(filepath.Join(filepath.Dir(h.ConfigPath), "discovery"), func(path string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() && (strings.HasSuffix(path, ".json") || strings.HasSuffix(path, ".txt")) {
			data, _ := os.ReadFile(path)
			assertNoMarker(t, h.Host, path, data)
			if strings.Contains(string(data), "/var/www") {
				t.Errorf("%s names a path", path)
			}
		}
		return nil
	})

	var envelope struct {
		Targets []struct {
			ID      string `json:"id"`
			Kind    string `json:"kind"`
			Status  string `json:"status"`
			Skipped int    `json:"skipped"`
		} `json:"targets"`
		BOM struct {
			Components []bomComponent `json:"components"`
		} `json:"bom"`
	}
	if err := json.Unmarshal(printed.stdout.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	statuses := map[string]int{}
	for _, target := range envelope.Targets {
		if target.Kind == "cms_extensions" {
			statuses[target.ID[strings.LastIndex(target.ID, ":")+1:]+" "+target.Status]++
		}
	}
	extensions := map[string]string{}
	var walk func([]bomComponent)
	walk = func(components []bomComponent) {
		for _, component := range components {
			if key := component.property("secmon:extension-key"); key != "" {
				extensions[component.property("secmon:extension-place")+"/"+key] = strings.Join([]string{
					component.Version, component.property("secmon:extension-header"), component.property("secmon:update-uri"), component.property("secmon:composer-name"),
				}, " ")
			}
			walk(component.Components)
		}
	}
	walk(envelope.BOM.Components)
	want := map[string]string{
		"plugins/marked":         "2.1.0 true other ",
		"plugins/secrets-vault":  " false  ",
		"plugins/late":           " false  ",
		"themes/plain":           "1.4 true other ",
		"custom-plugins/AcmeOne": "1.2.0 true  acme/one",
		"apps/Broken":            " false  ",
		"apps/Entity":            " false  ",
	}
	for key, value := range want {
		if extensions[key] != value {
			t.Errorf("%s: %q, want %q", key, extensions[key], value)
		}
	}
	if len(extensions) != len(want)+1 { // and the theme of the linked installation
		t.Errorf("extensions: %v", extensions)
	}
	for _, line := range []string{"wordpress read", "wordpress partial", "shopware read"} {
		if statuses[line] == 0 {
			t.Errorf("no target %s among %v", line, statuses)
		}
	}
	if !strings.Contains(discover.stderr.String(), "not read completely: partial (link_outside)") ||
		!strings.Contains(discover.stderr.String(), "1 files of CMS extensions were not opened") {
		t.Errorf("the journal of the discovery does not say it: %s", discover.stderr)
	}
}

type bomComponent struct {
	BOMRef     string `json:"bom-ref"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Properties []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"properties"`
	Components []bomComponent `json:"components"`
}

func (c bomComponent) property(name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// 1,500 plugin folders: the discovery reports 1,000, counts the rest (truncated), stays within
// its budget, and the numbers of the run are logged (go test -v).
func TestCMSWithFifteenHundredPluginFolders(t *testing.T) {
	h := buildCMSHost(t)
	site := "/var/www/many"
	writeFile(t, h.at(site+"/wp-includes/version.php"), "<?php\n$wp_version = '7.2';\n")
	for index := 0; index < 1500; index++ {
		name := fmt.Sprintf("plugin-%04d", index)
		writeFile(t, h.at(site+"/wp-content/plugins/"+name+"/"+name+".php"), header("Plugin Name: Plugin "+name, "Version: 1.0."+fmt.Sprint(index%100), "Author: Someone")+"\nrequire __DIR__ . '/includes/a.php';\n")
		writeFile(t, h.at(site+"/wp-content/plugins/"+name+"/uninstall.php"), "<?php\n// nothing\n")
		writeFile(t, h.at(site+"/wp-content/plugins/"+name+"/readme.txt"), "=== Plugin ===\n")
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	discover := newInvocation(h.Host, nil, "discover")
	if code := activate(discover.env); code != exitOK {
		t.Fatalf("discover failed with %d: %s", code, discover.stderr)
	}
	discoverTime := time.Since(start)
	runtime.ReadMemStats(&after)
	start = time.Now()
	printed := newInvocation(h.Host, nil, "print")
	if code := Run(printed.env); code != exitOK {
		t.Fatalf("print failed with %d: %s", code, printed.stderr)
	}
	printTime := time.Since(start)
	var envelope struct {
		Targets []struct {
			ID, Kind, Status string
			Skipped          int
		} `json:"targets"`
	}
	if err := json.Unmarshal(printed.stdout.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, target := range envelope.Targets {
		if target.Kind == "cms_extensions" {
			found = true
			if target.Status != "truncated" || target.Skipped != 500 {
				t.Errorf("target %+v", target)
			}
		}
	}
	if !found {
		t.Fatal("no target cms_extensions")
	}
	t.Logf("1,500 plugin folders: discover %s, %d files opened, %d directories listed, %.1f MiB allocated; print %s, body %d bytes",
		discoverTime.Round(time.Millisecond), len(discover.files.open), len(discover.files.list),
		float64(after.TotalAlloc-before.TotalAlloc)/(1<<20), printTime.Round(time.Millisecond), printed.stdout.Len())
	if discoverTime > 60*time.Second {
		t.Errorf("the discovery took %s", discoverTime)
	}
}

// cms_content_dirs outside the application: shared of a deployment named, its plugins read and
// nothing else in it (wp-config.php, uploads); an entry without effect is said by the discovery
// (number and path), by check-config, by the run, and at the target discovery (partial with
// content_dir_unused, never a path).
func TestAReleasedDirectoryAndAnEntryWithoutEffect(t *testing.T) {
	h := buildCMSHost(t)
	release := "/var/www/journal/releases/1"
	writeFile(t, h.at(release+"/wp-includes/version.php"), "<?php\n$wp_version = '7.2';\n")
	writeFile(t, h.at(release+"/wp-content/themes/basic/style.css"), "/*\nTheme Name: Basic\nVersion: 1.0\n*/\n")
	writeFile(t, h.at("/var/www/journal/shared/plugins/akismet/akismet.php"), header("Plugin Name: Akismet", "Version: 5.3"))
	h.bait("/var/www/journal/shared/wp-config.php", "<?php\ndefine( 'DB_PASSWORD', '"+h.marker("shared-wp-config")+"' );\n")
	h.bait("/var/www/journal/shared/uploads/2026/x.php", header("Plugin Name: "+h.marker("shared-upload"), "Version: 6.6.6"))
	for _, link := range [][2]string{{"../../../shared/plugins", release + "/wp-content/plugins"}, {"../../../shared/uploads", release + "/wp-content/uploads"}, {"releases/1", "/var/www/journal/current"}} {
		if err := os.Symlink(link[0], h.at(link[1])); err != nil {
			t.Fatal(err)
		}
	}
	h.Config["cms_content_dirs"] = []any{"/var/www/journal/shared", "/srv/not-there"}
	h.WriteConfig(t)

	discover := newInvocation(h.Host, nil, "discover")
	if code := activate(discover.env); code != exitOK {
		t.Fatalf("discover failed with %d: %s", code, discover.stderr)
	}
	if !strings.Contains(discover.stderr.String(), "cms_content_dirs[1] has no effect: it is missing") ||
		strings.Contains(discover.stderr.String(), "cms_content_dirs[0]") {
		t.Errorf("the journal of the discovery: %s", discover.stderr)
	}
	if !strings.Contains(discover.stdout.String(), "cms_content_dirs_unused=1\n") {
		t.Errorf("the summary: %s", discover.stdout)
	}
	check := newInvocation(h.Host, nil, "check-config")
	if code := Run(check.env); code != exitOK {
		t.Fatalf("check-config failed with %d: %s%s", code, check.stdout, check.stderr)
	}
	if !strings.Contains(check.stdout.String(), "ok: cms_content_dirs[0] /var/www/journal/shared: used by the discovery") ||
		!strings.Contains(check.stdout.String(), "notice: cms_content_dirs[1] /srv/not-there has no effect: it is missing") {
		t.Errorf("check-config: %s", check.stdout)
	}
	printed := newInvocation(h.Host, nil, "print")
	if code := Run(printed.env); code != exitOK {
		t.Fatalf("print failed with %d: %s", code, printed.stderr)
	}
	for _, run := range []invocation{discover, check, printed} {
		assertNoBaitOpened(t, h.Host, run.files)
		assertNoMarker(t, h.Host, "the output", run.stdout.Bytes())
	}
	for _, path := range append(append([]string(nil), discover.files.open...), discover.files.list...) {
		if strings.Contains(path, "wp-config") || strings.Contains(path, "/uploads") || strings.HasSuffix(path, "/shared") {
			t.Errorf("opened or listed %s", path)
		}
	}
	var envelope struct {
		Targets []struct {
			ID, Kind, Status string
			Reasons          []string
		} `json:"targets"`
	}
	if err := json.Unmarshal(printed.stdout.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	targets := map[string]string{}
	for _, target := range envelope.Targets {
		targets[target.Kind] = target.Status + " " + strings.Join(target.Reasons, ",")
	}
	if targets["cms_extensions"] != "read " || targets["discovery"] != "partial content_dir_unused" {
		t.Errorf("targets: %v", targets)
	}
	if !strings.Contains(printed.stdout.String(), `"name":"akismet"`) || strings.Contains(printed.stdout.String(), "/srv/not-there") {
		t.Errorf("the document: %s", printed.stdout)
	}
	// The run says it too, every time (print reports like a run).
	if !strings.Contains(printed.stderr.String(), "target discovery was not read completely: partial (content_dir_unused); remedy:") ||
		!strings.Contains(printed.stderr.String(), "cms_content_dirs[1] has no effect: it is missing") {
		t.Errorf("the messages of the run: %s", printed.stderr)
	}
}
