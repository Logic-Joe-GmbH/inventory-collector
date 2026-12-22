package discover

import (
	"encoding/json"
	"fmt"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"os"
	"path/filepath"

	"sort"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/cms"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

// layoutCase is one tree of layouts.json, the vector of the seam with the platform.
type layoutCase struct {
	Name       string            `json:"name"`
	Candidates []string          `json:"candidates"`
	Files      map[string]string `json:"files"`
	Links      map[string]string `json:"links"`
	Config     struct {
		CMSOff         bool                `json:"discovery_cms_off"`
		CMSContentDirs []config.ContentDir `json:"cms_content_dirs"`
	} `json:"config"`
	// NeverOpened: files the discovery must never open.
	NeverOpened []string `json:"neverOpened"`
	// Discovery: the target discovery, where the case says something of it.
	Discovery *struct {
		Status  string   `json:"status"`
		Reasons []string `json:"reasons"`
	} `json:"discovery"`
	Expect []struct {
		Application string  `json:"application"`
		CMS         string  `json:"cms"`
		Root        *string `json:"root"`
		Content     *string `json:"content"`
		Target      string  `json:"target"`
		// Reasons: the reasons of the target; missing: not part of the expectation.
		Reasons *[]string `json:"reasons"`
		Core    struct {
			Source       string  `json:"source"`
			ComposerName *string `json:"composerName"`
			Version      *string `json:"version"`
		} `json:"core"`
		Extensions         []layoutExtension `json:"extensions"`
		LockfileExtensions []layoutExtension `json:"lockfileExtensions"`
	} `json:"expect"`
}

type layoutExtension struct {
	Facts struct {
		Place               string  `json:"place"`
		Name                string  `json:"name"`
		Form                *string `json:"form"`
		Header              *bool   `json:"header"`
		UpdateURI           *string `json:"updateUri"`
		ComposerName        *string `json:"composerName"`
		ComposerType        *string `json:"composerType"`
		InstallerName       *string `json:"installerName"`
		ShopwarePluginClass *string `json:"shopwarePluginClass"`
	} `json:"facts"`
	Version *string `json:"version"`
}

func text(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func layouts(t *testing.T) []layoutCase {
	t.Helper()
	data, err := os.ReadFile(testhost.Testdata("cms-extensions", "layouts.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []layoutCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Cases) < 20 {
		t.Fatalf("only %d cases", len(vector.Cases))
	}
	return vector.Cases
}

// build writes the tree of a case below the root; links are made relative, so that the file
// system and the resolution of the discovery agree.
func (r *testRoot) build(c layoutCase) {
	r.t.Helper()
	for path, content := range c.Files {
		r.file("/"+path, content)
	}
	for path, target := range c.Links {
		relative, err := filepath.Rel(filepath.Dir(r.at("/"+path)), r.at("/"+target))
		if err != nil {
			r.t.Fatal(err)
		}
		r.link(relative, "/"+path)
	}
}

// pipeline runs what a host runs: the discovery, its list, and a run that reads the list.
func (r *testRoot) pipeline(options Options, cmsOff bool) (Result, []config.Application, *bom.Document, []detect.Target) {
	r.t.Helper()
	result, files := r.find(options)
	r.files = files
	dir := filepath.Join(r.t.TempDir(), "discovery")
	if err := os.Mkdir(dir, 0o750); err != nil {
		r.t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	s := fixtureStore(dir, uid)
	if err := os.WriteFile(filepath.Join(dir, "salt"), []byte(strings.Repeat("s", 32)), 0600); err != nil {
		r.t.Fatal(err)
	}
	a, b, err := s.Begin(false, readers.NewBudget())
	if err != nil {
		r.t.Fatal(err)
	}
	cfg := &config.Config{DiscoveryCMSOff: cmsOff}
	l, inv, obs := assemble(files, &result, cfg, Stamp{a.Generation, s.Now})
	if err := s.publish(a, l, inv, obs, result, b); err != nil {
		r.t.Fatal(err)
	}
	if _, _, err = s.Begin(true, readers.NewBudget()); err != nil {
		r.t.Fatal(err)
	}
	found, err := s.Load(cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	return result, found.Applications, found.Document, found.Targets
}

func property(component bom.Component, name string) string {
	for _, p := range component.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

func findComponent(components []bom.Component, ref string) *bom.Component {
	for index := range components {
		if components[index].BOMRef == ref {
			return &components[index]
		}
		if found := findComponent(components[index].Components, ref); found != nil {
			return found
		}
	}
	return nil
}

func extensionLine(place, name, form string, header bool, updateURI, composerName, version string) string {
	return strings.Join([]string{place, name, form, map[bool]string{true: "header", false: "no-header"}[header], updateURI, composerName, version}, " ")
}

// Every tree of layouts.json, through discovery, list and run: the application each
// installation belongs to, its root and content directory, the status of the target
// cms_extensions, the core, what is reported of each extension, and the facts of the lockfile.
func TestEveryLayoutOfTheVector(t *testing.T) {
	for _, c := range layouts(t) {
		t.Run(c.Name, func(t *testing.T) {
			r := newRoot(t)
			r.build(c)
			options := Options{CMSOff: c.Config.CMSOff}
			for _, dir := range c.Config.CMSContentDirs {
				entry := config.ContentDir{Content: "/" + dir.Content}
				if dir.Root != "" {
					entry.Root = "/" + dir.Root
				}
				options.CMSContentDirs = append(options.CMSContentDirs, entry)
			}
			result, apps, document, targets := r.pipeline(options, c.Config.CMSOff)
			opened := map[string]bool{}
			for _, path := range r.files.Opened() {
				opened[path] = true
			}
			for _, path := range c.NeverOpened {
				if opened[r.at("/"+path)] || opened["/"+path] {
					t.Errorf("opened %s", path)
				}
				if _, err := os.Lstat(r.at("/" + path)); err != nil {
					t.Errorf("the bait %s is not in the tree: %v", path, err)
				}
			}
			if c.Discovery != nil {
				// The run makes the target discovery partial with content_dir_unused for an
				// entry of cms_content_dirs without effect (internal/app); here: the list says so.
				unused := false
				for _, status := range result.ContentDirs {
					unused = unused || status != ContentDirUsed
				}
				want := false
				for _, reason := range c.Discovery.Reasons {
					want = want || reason == "content_dir_unused"
				}
				if unused != want {
					t.Errorf("entries of cms_content_dirs %v, want discovery %+v", result.ContentDirs, *c.Discovery)
				}
			}
			installations := 0
			for _, app := range result.Applications {
				installations += len(app.CMS)
			}
			want := 0
			for _, expect := range c.Expect {
				if expect.Target != "not_collected" {
					want++
				}
			}
			if installations != want {
				t.Errorf("%d installations, want %d", installations, want)
			}
			for _, expect := range c.Expect {
				var app *Application
				for index := range result.Applications {
					if result.Applications[index].Dir == "/"+expect.Application {
						app = &result.Applications[index]
					}
				}
				if app == nil {
					t.Fatalf("no application %s among %s", expect.Application, labels(result))
				}
				var installationRoot, installationContent string
				for _, installation := range app.CMS {
					if installation.CMS == expect.CMS {
						installationRoot, installationContent = installation.Root, installation.Content
					}
				}
				if expect.CMS == "wordpress" && "/"+text(expect.Root) != installationRoot && !(expect.Root == nil && installationRoot == "") {
					t.Errorf("root %q, want %q", installationRoot, text(expect.Root))
				}
				if expect.Content == nil && installationContent != "" || expect.Content != nil && installationContent != "/"+*expect.Content {
					t.Errorf("content %q, want %q", installationContent, text(expect.Content))
				}
				status, reasons := "", []string(nil)
				for _, target := range targets {
					if target.ID == "cms:"+app.Key+":"+expect.CMS {
						status, reasons = target.Status, target.Reasons
						if target.Kind != "cms_extensions" || target.RefPrefix != "app:"+app.Key+"/cms/"+expect.CMS+"/" {
							t.Errorf("target %+v", target)
						}
					}
				}
				if status != expect.Target {
					t.Errorf("target %q, want %q", status, expect.Target)
				}
				if expect.Reasons != nil && strings.Join(reasons, ",") != strings.Join(*expect.Reasons, ",") {
					t.Errorf("reasons %v, want %v", reasons, *expect.Reasons)
				}
				application := findComponent(document.Components, "app:"+app.Key)
				if application == nil {
					t.Fatal("no component of the application")
				}
				core := findComponent(document.Components, "app:"+app.Key+"/cms/wordpress")
				switch expect.Core.Source {
				case "version_file":
					if core == nil || core.Version != text(expect.Core.Version) || property(*core, detect.PropCMSRole) != "core" {
						t.Errorf("core %+v, want version %q", core, text(expect.Core.Version))
					}
				case "lockfile":
					if core != nil {
						t.Errorf("a core from the version file: %+v", core)
					}
					name := text(expect.Core.ComposerName)
					ref := "app:" + app.Key + "/composer/" + name + "@" + text(expect.Core.Version)
					lock := findComponent(application.Components, ref)
					if lock == nil {
						t.Errorf("the core %s of the lockfile is missing", ref)
					} else if expect.CMS == "wordpress" && property(*lock, detect.PropComposerType) != "wordpress-core" {
						t.Errorf("the core of the lockfile has the type %q", property(*lock, detect.PropComposerType))
					}
				}
				var got, wantLines []string
				var collect func([]bom.Component)
				collect = func(components []bom.Component) {
					for _, component := range components {
						if property(component, detect.PropExtensionKey) != "" && strings.HasPrefix(component.BOMRef, "app:"+app.Key+"/cms/"+expect.CMS+"/") {
							got = append(got, extensionLine(property(component, detect.PropExtensionPlace), component.Name, property(component, detect.PropExtensionForm),
								property(component, detect.PropExtensionHeader) == "true", property(component, detect.PropUpdateURI), property(component, detect.PropComposerName), component.Version))
						}
						collect(component.Components)
					}
				}
				collect(application.Components)
				for _, extension := range expect.Extensions {
					facts := extension.Facts
					header := facts.Header == nil || *facts.Header
					wantLines = append(wantLines, extensionLine(facts.Place, facts.Name, text(facts.Form), header, text(facts.UpdateURI), text(facts.ComposerName), text(extension.Version)))
				}
				sort.Strings(got)
				sort.Strings(wantLines)
				if strings.Join(got, "\n") != strings.Join(wantLines, "\n") {
					t.Errorf("extensions:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wantLines, "\n"))
				}
				for _, extension := range expect.LockfileExtensions {
					facts := extension.Facts
					ref := "app:" + app.Key + "/composer/" + text(facts.ComposerName) + "@" + text(extension.Version)
					lock := findComponent(application.Components, ref)
					if lock == nil {
						t.Errorf("lockfile package %s is missing", ref)
						continue
					}
					for _, fact := range [][2]string{{detect.PropComposerType, text(facts.ComposerType)}, {detect.PropInstallerName, text(facts.InstallerName)}, {detect.PropShopwarePluginClass, text(facts.ShopwarePluginClass)}} {
						if property(*lock, fact[0]) != fact[1] {
							t.Errorf("%s: %s %q, want %q", ref, fact[0], property(*lock, fact[0]), fact[1])
						}
					}
				}
			}
			_ = apps
		})
	}
}

// A deployment with current, releases and shared: WordPress in the release current links to,
// plugins and uploads linked to shared. The installation is found once, through current (its
// key stays across releases); an older release is never read; plugins, a link out of the
// release, make the target partial and are not read; uploads are never looked at. What lies in
// the release (themes, mu-plugins) is reported.
func TestADeploymentWithCurrentReleasesAndShared(t *testing.T) {
	r := newRoot(t)
	release := "/var/www/journal/releases/20261210"
	r.file(release+"/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
	r.file(release+"/wp-config.php", "<?php // BAIT-deploy-wp-config\n")
	r.file(release+"/wp-content/themes/twentytwentyfive/style.css", "/*\nTheme Name: Twenty Twenty-Five\nVersion: 1.2\n*/\n")
	r.file(release+"/wp-content/mu-plugins/rules.php", "<?php\n/**\n * Plugin Name: Rules\n * Version: 1.0.0\n */\n")
	r.file("/var/www/journal/releases/20261209/wp-includes/version.php", "<?php\n$wp_version = '7.1.4';\n")
	r.file("/var/www/journal/releases/20261209/wp-content/plugins/old/old.php", "<?php\n/**\n * Plugin Name: Old\n * Version: 0.1.0\n */\n")
	r.file("/var/www/journal/shared/plugins/akismet/akismet.php", "<?php\n/**\n * Plugin Name: Akismet\n * Version: 5.3\n */\n")
	r.file("/var/www/journal/shared/uploads/2026/upload.php", "<?php\n/**\n * Plugin Name: BAIT-deploy-upload\n * Version: 9.9\n */\n")
	r.link("../../../shared/plugins", release+"/wp-content/plugins")
	r.link("../../../shared/uploads", release+"/wp-content/uploads")
	r.link("releases/20261210", "/var/www/journal/current")

	result, _, document, targets := r.pipeline(Options{}, false)
	if len(result.Applications) != 1 || result.Applications[0].Dir != release || len(result.Applications[0].CMS) != 1 {
		t.Fatalf("applications: %+v", result.Applications)
	}
	app := result.Applications[0]
	if app.Key != legacyApplicationKey([]byte(strings.Repeat("s", 32)), "/var/www/journal/current") || app.Label != "journal" {
		t.Errorf("key and label: %s %s", app.Key, app.Label)
	}
	installation := app.CMS[0]
	if installation.Status != "partial" || strings.Join(installation.Reasons, ",") != cms.ReasonLinkOutside || installation.Core.Version != "7.2" {
		t.Errorf("installation: %+v", installation)
	}
	var names []string
	for _, extension := range installation.Extensions {
		names = append(names, extension.Place+"/"+extension.Name)
	}
	if strings.Join(names, " ") != "mu-plugins/rules.php themes/twentytwentyfive" {
		t.Errorf("extensions: %v", names)
	}
	status := ""
	for _, target := range targets {
		if target.ID == "cms:"+app.Key+":wordpress" {
			status = target.Status
		}
	}
	if status != "partial" {
		t.Errorf("target %q", status)
	}
	encoded, _ := bom.Encode(document)
	if strings.Contains(string(encoded), "BAIT") || strings.Contains(string(encoded), "akismet") || strings.Contains(string(encoded), "old") {
		t.Errorf("reported what it must not: %s", encoded)
	}
	for _, path := range r.files.Opened() {
		if strings.Contains(path, "wp-config") || strings.Contains(path, "/shared/") || strings.Contains(path, "20261209") {
			t.Errorf("opened %s", path)
		}
	}
}

// A run that still reads a list of version 2 (before the first discovery of this version)
// reports no target cms_extensions: that list says nothing about CMS. A list of version 2 that
// names a CMS is not valid.
func TestAListOfVersionTwoGivesNoTarget(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/blog/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
	r.file("/var/www/blog/composer.lock", `{"packages":[{"name":"roots/wordpress-no-content","version":"7.2","type":"wordpress-core"}],"packages-dev":[]}`)
	r.file("/var/www/blog/wp-content/plugins/akismet/akismet.php", "<?php\n/**\n * Plugin Name: Akismet\n * Version: 5.3\n */\n")
	result, files := r.find(Options{})
	dir := filepath.Join(t.TempDir(), "discovery")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	if _, err := Write(files, dir, result, uid); err != nil {
		t.Fatal(err)
	}
	list, gen := Current(dir)
	data, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"2", "3"} {
		changed := strings.Replace(string(data), `"version":4`, `"version":`+version, 1)
		if err := os.WriteFile(list, []byte(changed), 0640); err != nil {
			t.Fatal(err)
		}
		if found, err := Load(fsaccess.OS{}, list, gen, uid); err == nil || len(found.Applications) != 0 {
			t.Fatal("old generation accepted")
		}
	}
}

// deployment builds /var/www/<site>: WordPress in releases/1, current linking to it, plugins and
// uploads linked into shared, with bait in shared (wp-config.php, uploads with a header).
func (r *testRoot) deployment(site string) string {
	release := "/var/www/" + site + "/releases/1"
	r.file(release+"/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
	r.file(release+"/wp-content/themes/twentytwentyfive/style.css", "/*\nTheme Name: Twenty Twenty-Five\nVersion: 1.2\n*/\n")
	r.file("/var/www/"+site+"/shared/plugins/akismet/akismet.php", "<?php\n/**\n * Plugin Name: Akismet\n * Version: 5.3\n */\n")
	r.file("/var/www/"+site+"/shared/wp-config.php", "<?php // BAIT-shared-wp-config\n")
	r.file("/var/www/"+site+"/shared/uploads/2026/upload.php", "<?php\n/**\n * Plugin Name: BAIT-shared-upload\n * Version: 9.9\n */\n")
	r.link("../../../shared/plugins", release+"/wp-content/plugins")
	r.link("../../../shared/uploads", release+"/wp-content/uploads")
	r.link("releases/1", "/var/www/"+site+"/current")
	return release
}

// installationOf: the one installation of a system in the application at dir.
func installationOf(t *testing.T, result Result, dir, system string) (Application, cms.Installation) {
	t.Helper()
	for _, app := range result.Applications {
		for _, installation := range app.CMS {
			if app.Dir == dir && installation.CMS == system {
				return app, installation
			}
		}
	}
	t.Fatalf("no %s in %s among %s", system, dir, labels(result))
	return Application{}, cms.Installation{}
}

func extensionNames(installation cms.Installation) string {
	var names []string
	for _, extension := range installation.Extensions {
		names = append(names, extension.Place+"/"+extension.Name+"@"+extension.Version)
	}
	return strings.Join(names, " ")
}

// cms_content_dirs outside an application: a released directory a link of an installation ends
// in is read like the inside (only the place the link points to, only headers, never wp-config.php
// or uploads); a pair names the content directory no link leads to; an entry without effect says
// why, and nothing is guessed.
func TestContentDirectoriesOutsideTheApplication(t *testing.T) {
	type check struct {
		status, reasons, extensions string
		entries                     []string
	}
	cases := map[string]struct {
		build   func(r *testRoot) (dir string)
		entries []config.ContentDir
		want    check
	}{
		"deployment without an entry": {
			build: func(r *testRoot) string { return r.deployment("site") },
			want:  check{"partial", "link_outside", "themes/twentytwentyfive@1.2", nil},
		},
		"deployment with shared named": {
			build:   func(r *testRoot) string { return r.deployment("site") },
			entries: []config.ContentDir{{Content: "/var/www/site/shared"}},
			want:    check{"read", "", "plugins/akismet@5.3 themes/twentytwentyfive@1.2", []string{ContentDirUsed}},
		},
		"deployment with shared/plugins named": {
			build:   func(r *testRoot) string { return r.deployment("site") },
			entries: []config.ContentDir{{Content: "/var/www/site/shared/plugins"}},
			want:    check{"read", "", "plugins/akismet@5.3 themes/twentytwentyfive@1.2", []string{ContentDirUsed}},
		},
		"a link out of the released directory": {
			build: func(r *testRoot) string {
				release := r.deployment("site")
				r.file("/opt/elsewhere/plugins/hidden/hidden.php", "<?php\n/**\n * Plugin Name: BAIT-elsewhere\n * Version: 1.0.0\n */\n")
				if err := os.RemoveAll(r.at("/var/www/site/shared/plugins")); err != nil {
					t.Fatal(err)
				}
				r.link("../../../../opt/elsewhere/plugins", "/var/www/site/shared/plugins")
				return release
			},
			entries: []config.ContentDir{{Content: "/var/www/site/shared"}},
			want:    check{"partial", "link_outside", "themes/twentytwentyfive@1.2", []string{ContentDirNoInstallation}},
		},
		"a content directory outside as a pair": {
			build: func(r *testRoot) string {
				r.file("/var/www/bare/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
				r.file("/srv/bare-content/plugins/forms/forms.php", "<?php\n/**\n * Plugin Name: Forms\n * Version: 3.0.0\n */\n")
				r.file("/srv/bare-content/wp-config.php", "<?php // BAIT-pair-wp-config\n")
				return "/var/www/bare"
			},
			entries: []config.ContentDir{{Root: "/var/www/bare", Content: "/srv/bare-content"}},
			want:    check{"read", "", "plugins/forms@3.0.0", []string{ContentDirUsed}},
		},
		"the same as a path: no guess": {
			build: func(r *testRoot) string {
				r.file("/var/www/bare/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
				r.file("/srv/bare-content/plugins/forms/forms.php", "<?php\n/**\n * Plugin Name: Forms\n * Version: 3.0.0\n */\n")
				return "/var/www/bare"
			},
			entries: []config.ContentDir{{Content: "/srv/bare-content"}, {Content: "/srv/missing"}, {Root: "/var/www/other", Content: "/srv/bare-content"}},
			want:    check{"partial", "no_content_dir", "", []string{ContentDirNoInstallation, ContentDirNotFound, ContentDirNotFound}},
		},
		"a pair whose root meets two installations": {
			build: func(r *testRoot) string {
				r.file("/var/www/twice/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
				r.file("/var/www/twice/composer.lock", `{"packages":[],"packages-dev":[]}`)
				r.file("/var/www/twice/wp/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
				r.file("/srv/twice-content/plugins/forms/forms.php", "<?php\n/**\n * Plugin Name: Forms\n * Version: 3.0.0\n */\n")
				return "/var/www/twice"
			},
			entries: []config.ContentDir{{Root: "/var/www/twice", Content: "/srv/twice-content"}},
			want:    check{"partial", "no_content_dir", "", []string{ContentDirAmbiguous}},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRoot(t)
			dir := c.build(r)
			result, _, document, targets := r.pipeline(Options{CMSContentDirs: c.entries}, false)
			app, installation := installationOf(t, result, dir, cms.WordPress)
			if installation.Status != c.want.status || strings.Join(installation.Reasons, ",") != c.want.reasons {
				t.Errorf("installation %s %v, want %s %s", installation.Status, installation.Reasons, c.want.status, c.want.reasons)
			}
			if got := extensionNames(installation); got != c.want.extensions {
				t.Errorf("extensions %q, want %q", got, c.want.extensions)
			}
			if strings.Join(result.ContentDirs, ",") != strings.Join(c.want.entries, ",") {
				t.Errorf("entries %v, want %v", result.ContentDirs, c.want.entries)
			}
			for _, target := range targets {
				if target.ID == "cms:"+app.Key+":wordpress" && (target.Status != c.want.status || strings.Join(target.Reasons, ",") != c.want.reasons) {
					t.Errorf("target %+v", target)
				}
			}
			encoded, _ := bom.Encode(document)
			if strings.Contains(string(encoded), "BAIT") {
				t.Errorf("bait in the document: %s", encoded)
			}
			// The search for lockfiles lists /srv and /opt by their names as before; the reading
			// of CMS opens nothing there but the headers of the place a link or a pair leads to.
			for _, path := range r.files.Opened() {
				if strings.Contains(path, "wp-config") || strings.Contains(path, "/uploads") || strings.Contains(path, "/opt/elsewhere") ||
					c.want.extensions == "" && strings.Contains(path, "-content/") {
					t.Errorf("opened %s", path)
				}
			}
			for _, path := range r.files.Listed() {
				if strings.Contains(path, "/uploads") || strings.HasSuffix(path, "/shared") {
					t.Errorf("listed %s", path)
				}
			}
		})
	}
}

// Shopware: a place linked into a released directory is read as well.
func TestShopwareReadsAPlaceInAReleasedDirectory(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/store/composer.lock", `{"packages":[{"name":"shopware/core","version":"6.7.16","type":"symfony-bundle"}],"packages-dev":[]}`)
	r.file("/srv/store-shared/plugins/AcmeOne/composer.json", `{"name":"acme/one","type":"shopware-platform-plugin","version":"1.2.0","extra":{"shopware-plugin-class":"Acme\\One\\AcmeOne"}}`)
	r.dir("/var/www/store/custom")
	r.link("../../../../srv/store-shared/plugins", "/var/www/store/custom/plugins")
	for _, c := range []struct {
		entries         []config.ContentDir
		status, plugins string
	}{
		{nil, "partial", ""},
		{[]config.ContentDir{{Content: "/srv/store-shared"}}, "read", "custom-plugins/AcmeOne@1.2.0"},
	} {
		result, _ := r.find(Options{CMSContentDirs: c.entries})
		_, installation := installationOf(t, result, "/var/www/store", cms.Shopware)
		if installation.Status != c.status || extensionNames(installation) != c.plugins {
			t.Errorf("%v: %s %v %q", c.entries, installation.Status, installation.Reasons, extensionNames(installation))
		}
	}
}

// Two cores, the second without a content directory of its own: the wp-content of the first is
// not reported twice; the second is partial with content_shared.
func TestTwoCoresDoNotShareTheirExtensions(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/b/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
	r.file("/var/www/b/composer.lock", `{"packages":[],"packages-dev":[]}`)
	r.file("/var/www/b/wp-content/plugins/pb/pb.php", "<?php\n/**\n * Plugin Name: PB\n * Version: 1.0.0\n */\n")
	r.file("/var/www/b/wp/wp-includes/version.php", "<?php\n$wp_version = '7.1.4';\n")
	result, _ := r.find(Options{})
	_, first := installationOf(t, result, "/var/www/b", cms.WordPress)
	_, second := installationOf(t, result, "/var/www/b/wp", cms.WordPress)
	if first.Status != "read" || extensionNames(first) != "plugins/pb@1.0.0" {
		t.Errorf("first: %s %v %q", first.Status, first.Reasons, extensionNames(first))
	}
	if second.Status != "partial" || strings.Join(second.Reasons, ",") != cms.ReasonContentShared || len(second.Extensions) != 0 {
		t.Errorf("second: %s %v %q", second.Status, second.Reasons, extensionNames(second))
	}
}

// The budget for reading is shared by the discovery; once it is spent, what comes is counted, and
// the reason is budget_spent, not an unreadable core.
func TestASpentBudgetNamesItself(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/a/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
	for _, name := range []string{"one", "two", "three"} {
		r.file("/var/www/a/wp-content/plugins/"+name+"/"+name+".php", "<?php\n/**\n * Plugin Name: "+name+"\n * Version: 1.0.0\n */\n"+strings.Repeat("/", 40)+"\n")
	}
	r.file("/var/www/z/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
	r.dir("/var/www/z/wp-content/plugins")
	defer func(before int64) { maxCMSReadBytes = before }(maxCMSReadBytes)
	maxCMSReadBytes = 150
	result, _ := r.find(Options{})
	_, first := installationOf(t, result, "/var/www/a", cms.WordPress)
	_, last := installationOf(t, result, "/var/www/z", cms.WordPress)
	if first.Status != "truncated" || first.Skipped == 0 || strings.Join(first.Reasons, ",") != cms.ReasonBudgetSpent {
		t.Errorf("first: %s %d %v", first.Status, first.Skipped, first.Reasons)
	}
	if last.Status != "partial" || strings.Join(last.Reasons, ",") != cms.ReasonBudgetSpent {
		t.Errorf("last: %s %v", last.Status, last.Reasons)
	}
}

// Beyond the names a directory lists, the names that could be extensions are counted to the end:
// what is reported and what is counted make the whole.
func TestNamesBeyondTheListingAreCounted(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/many/wp-includes/version.php", "<?php\n$wp_version = '7.2';\n")
	for index := 0; index < 25; index++ {
		name := fmt.Sprintf("p%02d", index)
		r.file("/var/www/many/wp-content/plugins/"+name+"/"+name+".php", "<?php\n/**\n * Plugin Name: "+name+"\n * Version: 1.0.0\n */\n")
	}
	r.file("/var/www/many/wp-content/plugins/readme.txt", "x")
	r.file("/var/www/many/wp-content/plugins/.hidden/x.php", "x")
	defer func(before int) { maxDirNames = before }(maxDirNames)
	maxDirNames = 10
	result, _ := r.find(Options{})
	_, installation := installationOf(t, result, "/var/www/many", cms.WordPress)
	if installation.Status != "truncated" || len(installation.Extensions)+installation.Skipped != 25 {
		t.Errorf("%s: %d reported, %d counted", installation.Status, len(installation.Extensions), installation.Skipped)
	}
}
