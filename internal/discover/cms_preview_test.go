package discover_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/app"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

// Exercise both commands and the sender's actual envelope builder without
// opening a connection. Pin the four receiver examples across upgrades.
func TestCMSPrivatePreview(t *testing.T) {
	defer func(local *time.Location) { time.Local = local }(time.Local)
	h := testhost.Build(t, "https://ingest.example.test")
	dir := filepath.Join(filepath.Dir(h.ConfigPath), "discovery")
	if err := os.Mkdir(dir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "salt"), bytes.Repeat([]byte("s"), 32), 0600); err != nil {
		t.Fatal(err)
	}
	h.Config["discovery_dir"] = dir
	h.Config["collect"] = []string{"applications", "cms"}
	delete(h.Config, "applications")
	delete(h.Config, "container_list")
	file := func(path, value string) {
		t.Helper()
		path = filepath.Join(h.Root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	file("/var/www/blog/wp-includes/version.php", "<?php\n$wp_version = '6.6.1';\n")
	file("/var/www/shop/composer.lock", `{"packages":[{"name":"shopware/core","version":"6.7.16","type":"symfony-bundle"},{"name":"synthetic/shop","version":"1.2.3","type":"shopware-platform-plugin","extra":{"shopware-plugin-class":"Synthetic\\SyntheticShop","installer-name":"synthetic-installer"}}],"packages-dev":[]}`)
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	invoke := func(args ...string) string {
		t.Helper()
		var out, diagnostics bytes.Buffer
		env := app.Env{
			Args: append(args, "--config", h.ConfigPath), Stdout: &out, Stderr: &diagnostics, Version: "0.6.0",
			UID: 1000, AdminUID: uid, SystemRoot: h.Root, Files: fsaccess.OS{}, SearchFiles: fsaccess.OS{},
			Now: time.Now, IsPerson: func(uint32) bool { return false },
			Uptime:    func() (time.Duration, error) { return time.Hour, nil },
			Livepatch: func() ([]detect.Livepatch, string) { return nil, "unsupported" },
			Probe: func() discover.Proof {
				return discover.Proof{SafeOutput: true, Accounts: fsaccess.Accounts{UID: uid, GID: gid}}
			},
			Store: func(_ string, now time.Time) (discover.Store, error) {
				return discover.Store{Dir: dir, Activation: strings.Repeat("a", 32), UID: uid, GID: gid, Now: now}, nil
			},
		}
		if app.Run(env) != 0 {
			t.Fatal(args, diagnostics.String())
		}
		if strings.Contains(strings.ToLower(diagnostics.String()), "synthetic") {
			t.Fatal("extension leaked to diagnostics")
		}
		return out.String()
	}
	keys := []string{
		"hmac:7eceec61039f6255f9bf4a56ae647c0771d047c6a580fd8486db275440830fe3.php",
		"hmac:b79e3072a84b10374541dfe168376797a62d39fc0a65bec5db43be4c1247f6c4",
		"hmac:b7df04d856be1ead435cbafc1f82cde6c20fdc4783fa9a3deb42707f78c09945",
		"hmac:8129f89256f543ff0b52b41422230f47befbd65ea3adb63eba7bf1975ac1ae25",
	}
	for _, version := range []string{"1.2.3", "2.3.4"} {
		header := "<?php\n/*\nPlugin Name: private-caption\nVersion: " + version + "\n"
		file("/var/www/blog/wp-content/plugins/synthetic-blog.php", header+"Update URI: https://private-url.example.test\n*/\n")
		file("/var/www/blog/wp-content/plugins/synthetic-folder/synthetic-folder.php", header+"*/\n")
		file("/var/www/blog/wp-content/themes/synthetic-theme/style.css", "/*\nTheme Name: private-caption\nVersion: "+version+"\n*/\n")
		file("/var/www/shop/custom/plugins/SyntheticDirectory/composer.json", `{"name":"synthetic/shop","type":"shopware-platform-plugin","version":"`+version+`","extra":{"shopware-plugin-class":"Synthetic\\SyntheticShop"}}`)
		for _, hidden := range []bool{false, true} {
			h.Config["no_names"] = hidden
			h.WriteConfig(t)
			summary := invoke("discover") + invoke("discover", "--retry-if-changed")
			if strings.Contains(strings.ToLower(summary), "synthetic") || !strings.Contains(summary, "cms_extensions=4") {
				t.Fatal(summary)
			}
			for _, name := range []string{"applications.json", "inventory.json", "observations.json", "summary.txt"} {
				data, err := os.ReadFile(filepath.Join(dir, "current", name))
				if err != nil || hidden && bytes.Contains(bytes.ToLower(data), []byte("synthetic")) {
					t.Fatal(name, err)
				}
			}
			for _, body := range []string{invoke("print"), invoke("print", "--pretty")} {
				var compact bytes.Buffer
				if err := json.Compact(&compact, []byte(body)); err != nil {
					t.Fatal(err)
				}
				wire := compact.String()
				if strings.Contains(wire, "private-caption") || strings.Contains(wire, "private-url") ||
					!strings.Contains(wire, `"name":"openssl"`) || !strings.Contains(wire, `"name":"wordpress"`) || !strings.Contains(wire, `"name":"shopware/core"`) ||
					!strings.Contains(wire, `"name":"secmon:update-uri","value":"other"`) {
					t.Fatal("missing core or invalid header projection")
				}
				if hidden && (strings.Contains(strings.ToLower(wire), "synthetic") || strings.Contains(wire, "secmon:composer-name") || !strings.Contains(wire, `"name":"private"`)) {
					t.Fatal("private extension or Composer metadata disclosed, or dependency dropped")
				}
				for i, open := range []string{"synthetic-blog.php", "synthetic-folder", "synthetic-theme", "SyntheticShop"} {
					want, copies := open, 0
					if hidden {
						want, copies = keys[i], 3
					}
					if !strings.Contains(wire, `"name":"`+want+`","version":"`+version+`"`) || strings.Count(wire, keys[i]) != copies {
						t.Fatalf("wrong identity for %s at %s (hidden=%t)", open, version, hidden)
					}
				}
				if !hidden && !strings.Contains(wire, `"name":"secmon:composer-name","value":"synthetic/shop"`) {
					t.Fatal("lost open Shopware composer name")
				}
			}
		}
	}
}
