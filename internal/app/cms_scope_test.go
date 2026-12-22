package app

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
)

func scopeWordPress(t *testing.T, dir string) {
	t.Helper()
	writeFile(t, filepath.Join(dir, "wp-includes/version.php"), "<?php\n$wp_version = '7.2';\n")
	writeFile(t, filepath.Join(dir, "wp-content/plugins/sample/sample.php"), pluginHeader("Plugin Name: Sample", "Version: 5.3.74"))
}

func checkCMSRoot(t *testing.T, data []byte, hidden bool) string {
	t.Helper()
	var body struct {
		Targets []detect.Target
		BOM     struct {
			Components   []json.RawMessage
			Dependencies []bom.Dependency
		}
	}
	if json.Unmarshal(data, &body) != nil || len(body.BOM.Dependencies) != 0 {
		t.Fatal("broken structural inventory")
	}
	var target detect.Target
	for _, item := range body.Targets {
		if item.Kind == detect.KindLockfile {
			t.Fatal("lockfile target without applications")
		}
		if item.Kind == detect.KindCMSExtensions {
			if target.ID != "" {
				t.Fatal("duplicate CMS")
			}
			target = item
		}
	}
	if target.Status != "read" {
		t.Fatal("missing WordPress measurement")
	}
	var key string
	for _, raw := range body.BOM.Components {
		var c bom.Component
		if json.Unmarshal(raw, &c) != nil {
			t.Fatal("invalid component")
		}
		if !strings.HasPrefix(c.BOMRef, "app:") {
			continue
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || len(fields) != 5 || c.Type != "application" || len(c.Properties) != 3 || key != "" {
			t.Fatal("wrong CMS root fields")
		}
		key = strings.TrimPrefix(c.BOMRef, "app:")
		props := map[string]string{}
		for _, p := range c.Properties {
			props[p.Name] = p.Value
		}
		instance := props["secmon:instance-key"]
		if len(key) != 16 || strings.Trim(key+instance, "0123456789abcdef") != "" || c.Name != "app-"+key[:6] ||
			props["secmon:application-key"] != key || props["secmon:discovered"] != "true" || len(instance) != 64 ||
			target.ID != "cms:"+key+":wordpress" || target.RefPrefix != c.BOMRef+"/cms/wordpress/" || len(c.Components) != 1 {
			t.Fatal("wrong structural identity")
		}
		core := c.Components[0]
		if core.BOMRef+"/" != target.RefPrefix || core.Name != "wordpress" || len(core.Components) != 1 {
			t.Fatal("missing bound core")
		}
		plugin := core.Components[0]
		if (plugin.Name == "sample") == hidden || strings.HasPrefix(plugin.Name, "hmac:") != hidden ||
			plugin.BOMRef != target.RefPrefix+"plugins/"+plugin.Name || plugin.Version != "5.3.74" {
			t.Fatal("wrong extension projection")
		}
	}
	if key == "" {
		t.Fatal("no structural parent")
	}
	return key
}

func TestCMSOnlyWire(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		h := configuredSite(t, hidden)
		server := newReceiver(t, nil)
		h.Config["platform_url"] = server.server.URL
		h.Config["collect"] = []string{"cms"}
		dir := filepath.Join(h.Root, "srv/scopebait")
		scopeWordPress(t, dir)
		writeFile(t, filepath.Join(dir, "composer.lock"), `{"packages":[]}`)
		h.WriteConfig(t)
		scan := newInvocation(h.Host, nil, "discover")
		scan.env.Version = "0.6.0"
		if activate(scan.env) != exitOK || !strings.Contains(scan.stdout.String(), "applications=0\n") {
			t.Fatal("technical parent counted as an application", scan.stderr)
		}
		artifacts := [][]byte{scan.stdout.Bytes(), scan.stderr.Bytes()}
		for _, name := range []string{"summary.txt", "applications.json", "inventory.json"} {
			raw, err := os.ReadFile(filepath.Join(h.dir, "current", name))
			if err != nil {
				t.Fatal(err)
			}
			artifacts = append(artifacts, raw)
		}
		var key string
		for _, args := range [][]string{{"print"}, {"print", "--pretty"}} {
			preview := sshInvocation(h.Host, args...)
			sshInventory(t, h.Host, preview)
			got := checkCMSRoot(t, preview.stdout.Bytes(), hidden)
			if key != "" && got != key {
				t.Fatal("unstable preview")
			}
			key = got
			artifacts = append(artifacts, preview.stdout.Bytes(), preview.stderr.Bytes())
		}
		send := newInvocation(h.Host, server.roots(), "run")
		send.env.Version = "0.6.0"
		if Run(send.env) != exitOK || len(server.requests()) != 1 || checkCMSRoot(t, server.requests()[0].Body, hidden) != key {
			t.Fatal("incorrect delivery", send.stderr)
		}
		artifacts = append(artifacts, server.requests()[0].Body, send.stderr.Bytes())
		for _, raw := range artifacts {
			for _, bait := range []string{"scopebait", "manualtest", "sys_manual", "privatebait", "secmon:application-origin", "secmon:application-owner", "secmon:application-label"} {
				if bytes.Contains(raw, []byte(bait)) || hidden && bytes.Contains(raw, []byte("sample")) {
					t.Fatal("excluded application or hidden extension disclosed")
				}
			}
		}
	}
}
