package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

const valid = `{
  "platform_url": "https://ingest.example.test",
  "token_file": "/etc/inventory-collector/token",
  "host_label": "web-01",
  "applications": [
    {"service": "website", "environment": "production", "kind": ["composer", "npm"], "path": "/srv/website/current", "system": "sys_1"}
  ],
  "product_rules": [
    {"name": "tomcat", "file": "/opt/tomcat/RELEASE-NOTES", "pattern": "Apache Tomcat Version ([0-9.]+)", "cpe_vendor": "apache", "cpe_product": "tomcat"}
  ],
  "container_list": "/var/lib/inventory-collector/containers.tsv",
  "syft": {"path": "/usr/local/lib/inventory-collector/syft", "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
           "targets": [{"path": "/srv/website/current/lib", "service": "website"}]}
}`

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StateFile != DefaultStateFile || cfg.LogFile != DefaultLogFile || cfg.MaxBodyBytes != DefaultMaxBodyBytes || cfg.ContainerListMaxAgeHours != 36 {
		t.Errorf("defaults: %+v", cfg)
	}
	files := cfg.Applications[0].Lockfiles()
	if files["composer"] != "/srv/website/current/composer.lock" || files["npm"] != "/srv/website/current/package-lock.json" || len(files) != 2 {
		t.Errorf("lockfiles: %v", files)
	}
	if cfg.ProductRules[0].Regexp == nil {
		t.Error("the pattern of the rule is not compiled")
	}
}

func TestParseRejects(t *testing.T) {
	for name, test := range map[string]struct{ old, new, problem string }{
		"unknown member":          {`"host_label"`, `"command": "id", "host_label"`, "unknown field"},
		"plain http":              {"https://ingest.example.test", "http://ingest.example.test", "platform_url"},
		"credentials in address":  {"https://ingest", "https://user:" + "secret@ingest", "platform_url"},
		"host label":              {`"web-01"`, `"web\n01"`, "host_label"},
		"relative path":           {"/srv/website/current\"", "srv/website\"", "applications[0].path"},
		"path with ..":            {"/srv/website/current\"", "/srv/website/../../etc\"", "applications[0].path"},
		"whole file system":       {"/srv/website/current\"", "/\"", "applications[0].path"},
		"environment":             {`"production"`, `"prod"`, "applications[0].environment"},
		"kind":                    {`["composer", "npm"]`, `["composer", "maven"]`, "applications[0].kind"},
		"system":                  {`"sys_1"`, `""`, "applications[0].system"},
		"rule reads .env":         {"/opt/tomcat/RELEASE-NOTES", "/srv/website/current/.env", "product_rules[0].file"},
		"rule reads a key":        {"/opt/tomcat/RELEASE-NOTES", "/etc/ssl/private/server.key", "product_rules[0].file"},
		"rule with a glob":        {"/opt/tomcat/RELEASE-NOTES", "/opt/*/RELEASE-NOTES", "product_rules[0].file"},
		"rule without group":      {"([0-9.]+)", "[0-9.]+", "product_rules[0].pattern"},
		"rule with two groups":    {"([0-9.]+)", "([0-9]+)\\\\.([0-9]+)", "product_rules[0].pattern"},
		"rule with broken syntax": {"([0-9.]+)", "([0-9.]+", "product_rules[0].pattern"},
		"half a cpe":              {`"cpe_vendor": "apache", `, ``, "cpe_vendor and cpe_product"},
		"container list .env":     {"containers.tsv", ".env", "container_list"},
		"syft checksum":           {`"0000000000000000000000000000000000000000000000000000000000000000"`, `"abc"`, "syft.sha256"},
		"syft unknown service":    {`"service": "website"}]}`, `"service": "other"}]}`, "syft.targets[0].service"},
		"second document":         {"\n}", "\n} {}", "after the JSON document"},
		// A rule reads the version file of a product, never a configuration.
		"rule reads wp-config":    {"/opt/tomcat/RELEASE-NOTES", "/var/www/site/wp-config.php", "product_rules[0].file"},
		"rule reads parameters":   {"/opt/tomcat/RELEASE-NOTES", "/srv/app/config/parameters.yml", "product_rules[0].file"},
		"rule reads tomcat users": {"/opt/tomcat/RELEASE-NOTES", "/opt/tomcat/conf/tomcat-users.xml", "product_rules[0].file"},
		"rule reads below /etc":   {"/opt/tomcat/RELEASE-NOTES", "/etc/mysql/debian.cnf", "product_rules[0].file"},
		"rule reads a home":       {"/opt/tomcat/RELEASE-NOTES", "/home/deploy/app/VERSION", "product_rules[0].file"},
		"rule reads settings":     {"/opt/tomcat/RELEASE-NOTES", "/srv/app/settings.local.php", "product_rules[0].file"},
		"npm and pnpm together":   {`["composer", "npm"]`, `["npm", "pnpm"]`, "npm and pnpm cannot be combined"},
		"age of the list":         {`"container_list":`, `"container_list_max_age_hours": 9999, "container_list":`, "container_list_max_age_hours"},
	} {
		if !strings.Contains(valid, test.old) {
			t.Fatalf("%s: the valid configuration does not contain %q", name, test.old)
		}
		_, err := Parse([]byte(strings.Replace(valid, test.old, test.new, 1)))
		if err == nil || !strings.Contains(err.Error(), test.problem) {
			t.Errorf("%s: expected a problem with %q, got %v", name, test.problem, err)
		}
	}
	twice := strings.Replace(valid, `"applications": [`, `"applications": [
    {"service": "website", "environment": "staging", "kind": [], "path": "/srv/other", "system": "sys_2"},`, 1)
	if _, err := Parse([]byte(twice)); err == nil || !strings.Contains(err.Error(), "configured twice") {
		t.Errorf("the same service twice: %v", err)
	}
}

func TestLoadChecksWhoCanChangeTheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(valid), 0o644); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	if _, err := Load(fsaccess.OS{}, path, uid); err != nil {
		t.Fatalf("a file of the administrator: %v", err)
	}
	if _, err := Load(fsaccess.OS{}, path, uid+1); err == nil || !strings.Contains(err.Error(), "must belong to the administrator") {
		t.Errorf("a file of another user: %v", err)
	}
	for _, mode := range []os.FileMode{0o664, 0o646, 0o666} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(fsaccess.OS{}, path, uid); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	// A directory others can write to lets them replace the file.
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(fsaccess.OS{}, path, uid); err == nil {
		t.Error("a configuration in a directory writable by others was accepted")
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(fsaccess.OS{}, link, uid); err == nil {
		t.Error("a symbolic link was accepted as configuration")
	}
}

func TestReadToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	write := func(content string, mode os.FileMode) {
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("smh_0123456789abcdefghij\n", 0o640)
	if token, err := ReadToken(fsaccess.OS{}, path); err != nil || token != "smh_0123456789abcdefghij" {
		t.Errorf("token: %q %v", token, err)
	}
	write("smh_0123456789abcdefghij\n", 0o644)
	if _, err := ReadToken(fsaccess.OS{}, path); err == nil {
		t.Error("a token readable by everyone was accepted")
	}
	for _, content := range []string{"", "short", "two lines 0123456789\nabcdefghij0123456789", strings.Repeat("a", 600)} {
		write(content, 0o600)
		if _, err := ReadToken(fsaccess.OS{}, path); err == nil || strings.Contains(err.Error(), "abcdefghij") {
			t.Errorf("content %q: %v", content, err)
		}
	}
}

func TestRuleFilesThatAreAllowed(t *testing.T) {
	for _, path := range []string{
		"/opt/tomcat/RELEASE-NOTES", "/opt/app/VERSION", "/usr/share/product/version.txt", "/var/www/nextcloud/version.php",
		"/var/www/wordpress/wp-includes/version.php", "/opt/jira/atlassian-jira/META-INF/maven/pom.properties", "/opt/solr/CHANGES.txt",
	} {
		if reason := RuleFileRefused(path); reason != "" {
			t.Errorf("%s is refused: %s", path, reason)
		}
	}
}

// cms_content_dirs: a path, or a pair of root and content; never / or a directory of the system.
func TestContentDirectories(t *testing.T) {
	with := func(entries string) string {
		return strings.Replace(valid, `"host_label": "web-01",`, `"host_label": "web-01", "cms_content_dirs": `+entries+`,`, 1)
	}
	cfg, err := Parse([]byte(with(`["/var/www/site/shared", {"root": "/var/www/bare", "content": "/srv/bare-content"}]`)))
	if err != nil {
		t.Fatal(err)
	}
	want := []ContentDir{{Content: "/var/www/site/shared"}, {Root: "/var/www/bare", Content: "/srv/bare-content"}}
	if len(cfg.CMSContentDirs) != 2 || cfg.CMSContentDirs[0] != want[0] || cfg.CMSContentDirs[1] != want[1] {
		t.Errorf("entries: %+v", cfg.CMSContentDirs)
	}
	for name, entries := range map[string]string{
		"the root of the file system": `["/"]`,
		"below /etc":                  `["/etc/wordpress"]`,
		"/usr":                        `["/usr"]`,
		"below /root":                 `["/root/site/wp-content"]`,
		"a pair with /proc":           `[{"root": "/var/www/bare", "content": "/proc/self"}]`,
		"a root below /sys":           `[{"root": "/sys/x", "content": "/srv/bare-content"}]`,
		"a pair without content":      `[{"root": "/var/www/bare"}]`,
		"a pair without root":         `[{"content": "/srv/bare-content"}]`,
		"another member":              `[{"root": "/var/www/bare", "content": "/srv/c", "x": 1}]`,
		"a relative path":             `["srv/bare-content"]`,
		"a number":                    `[1]`,
	} {
		if _, err := Parse([]byte(with(entries))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
