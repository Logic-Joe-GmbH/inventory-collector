package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

// Keep the pre-0.6 contract frozen. Only TestPrintCurrentGolden records new output.
//
// The sample system has, besides what its configuration names, three installations of CMS the
// discovery finds: WordPress in a document root, WordPress with Bedrock and Composer, Shopware
// with plugins of the store, of the folder custom and an app, and a deployment whose plugins
// lie in shared (partial, link_outside), with an entry of cms_content_dirs without effect. The discovery runs with a
// fixed salt, so that the keys of the found applications stay the same.
func TestPrintGolden(t *testing.T) {
	host := testhost.Build(t, "https://ingest.example.test")
	addCMSInstallations(t, host)
	if code := activate(newInvocation(host, nil, "discover").env); code != exitOK {
		t.Fatal("the discovery failed")
	}
	run := newInvocation(host, nil, "print")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("print failed with %d: %s", code, run.stderr)
	}
	golden := testhost.Testdata("print-0.5.0.golden.json")
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(run.stdout.Bytes(), want) {
		t.Errorf("the output of print differs from the frozen fixture %s", golden)
	}

	// print --pretty shows the same content, indented.
	pretty := newInvocation(host, nil, "print", "--pretty")
	if code := Run(pretty.env); code != exitOK {
		t.Fatalf("print --pretty failed: %s", pretty.stderr)
	}
	var compact bytes.Buffer
	if err := jsonCompact(&compact, pretty.stdout.Bytes()); err != nil || !bytes.Equal(append(compact.Bytes(), '\n'), want) {
		t.Errorf("print --pretty does not show the same content")
	}
	// print leaves no trace: no state, no log.
	for _, path := range []string{host.LogFile, host.StateFile} {
		if _, err := os.Stat(path); err == nil {
			t.Errorf("print wrote %s", path)
		}
	}
}

func pluginHeader(lines ...string) string {
	return "<?php\n/**\n * " + strings.Join(lines, "\n * ") + "\n */\n"
}

// addCMSInstallations puts the installations of CMS of the sample system in place and sets the
// discovery up with a fixed salt.
func addCMSInstallations(t *testing.T, host *testhost.Host) {
	t.Helper()
	at := func(path string) string { return filepath.Join(host.Root, path) }
	files := map[string]string{
		// WordPress in a document root: plugins of a folder and of a file, one with Update URI
		// of another host, a must-use plugin without a header, a theme.
		"/var/www/blog/wp-includes/version.php":                      "<?php\n$wp_version = '7.2';\n",
		"/var/www/blog/wp-content/plugins/akismet/akismet.php":       pluginHeader("Plugin Name: Akismet Anti-spam", "Version: 5.3"),
		"/var/www/blog/wp-content/plugins/hello.php":                 pluginHeader("Plugin Name: Hello Dolly", "Version: 1.7.2"),
		"/var/www/blog/wp-content/plugins/forms-fork/forms-fork.php": pluginHeader("Plugin Name: Forms Fork", "Version: 4.0.0", "Update URI: https://updates.example.com/forms-fork/"),
		"/var/www/blog/wp-content/plugins/index.php":                 "<?php\n// Silence is golden.\n",
		"/var/www/blog/wp-content/mu-plugins/disable-comments.php":   "<?php\nadd_filter( 'comments_open', '__return_false' );\n",
		"/var/www/blog/wp-content/themes/twentytwentyfive/style.css": "/*\nTheme Name: Twenty Twenty-Five\nVersion: 1.2\n*/\n",
		// Bedrock: the core in web/wp, the content in web/app, packages of the lockfile with
		// their type and installer name.
		"/srv/press/composer.lock": `{"packages":[` +
			`{"name":"roots/wordpress-no-content","version":"7.2","type":"wordpress-core"},` +
			`{"name":"wpackagist-plugin/wordpress-seo","version":"24.1","type":"wordpress-plugin"},` +
			`{"name":"acme/forms-pro","version":"3.0.0","type":"wordpress-plugin","extra":{"installer-name":"forms-pro-custom"}},` +
			`{"name":"roots/bedrock-autoloader","version":"1.1.0","type":"wordpress-muplugin"}],"packages-dev":[]}`,
		"/srv/press/web/wp/wp-includes/version.php":                               "<?php\n$wp_version = '7.2';\n",
		"/srv/press/web/app/plugins/wordpress-seo/wp-seo.php":                     pluginHeader("Plugin Name: Yoast SEO", "Version: 24.1"),
		"/srv/press/web/app/plugins/forms-pro-custom/forms-pro.php":               pluginHeader("Plugin Name: Forms Pro", "Version: 3.0.0"),
		"/srv/press/web/app/mu-plugins/bedrock-autoloader/bedrock-autoloader.php": pluginHeader("Plugin Name: Bedrock Autoloader", "Version: 1.1.0"),
		// Shopware: the core in the lockfile, a plugin of the store, plugins in custom, an app.
		"/var/www/shop/composer.lock": `{"packages":[` +
			`{"name":"shopware/core","version":"6.7.16","type":"symfony-bundle"},` +
			`{"name":"store.shopware.com/swagplatformsecurity","version":"4.0.21","type":"shopware-platform-plugin","extra":{"shopware-plugin-class":"Swag\\Security\\SwagPlatformSecurity"}}],"packages-dev":[]}`,
		"/var/www/shop/custom/plugins/AcmeTheme/composer.json":           `{"name":"acme/theme-plugin","type":"shopware-platform-plugin","version":"1.4.0","extra":{"shopware-plugin-class":"Acme\\Theme\\AcmeTheme"}}`,
		"/var/www/shop/custom/static-plugins/AcmeCheckout/composer.json": `{"name":"acme/checkout","type":"shopware-platform-plugin","version":"2.0.0","extra":{"shopware-plugin-class":"Acme\\Checkout\\AcmeCheckout"}}`,
		"/var/www/shop/custom/apps/AcmeConnector/manifest.xml":           "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<manifest>\n  <meta>\n    <name>AcmeConnector</name>\n    <version>1.2.0</version>\n  </meta>\n</manifest>\n",
		// A deployment: current links to releases/1, plugins link into shared, which the
		// configuration does not name: partial with link_outside, the theme reported.
		"/var/www/journal/releases/1/wp-includes/version.php":                      "<?php\n$wp_version = '7.2';\n",
		"/var/www/journal/releases/1/wp-content/themes/twentytwentyfive/style.css": "/*\nTheme Name: Twenty Twenty-Five\nVersion: 1.2\n*/\n",
		"/var/www/journal/shared/plugins/akismet/akismet.php":                      pluginHeader("Plugin Name: Akismet Anti-spam", "Version: 5.3"),
	}
	for path, content := range files {
		if err := os.MkdirAll(filepath.Dir(at(path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at(path), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, link := range [][2]string{{"releases/1", "/var/www/journal/current"}, {"../../../shared/plugins", "/var/www/journal/releases/1/wp-content/plugins"}} {
		if err := os.Symlink(link[0], at(link[1])); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(filepath.Dir(host.ConfigPath), "discovery")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "salt"), []byte(strings.Repeat("s", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	host.Config["discovery_dir"] = dir
	// An entry without effect: the target discovery is partial with content_dir_unused.
	host.Config["cms_content_dirs"] = []any{"/srv/content-not-there"}
	host.WriteConfig(t)
}
