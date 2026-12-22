package discover

import (
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/cms"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func TestCMSPrivateIdentityDomains(t *testing.T) {
	names, err := (&config.Config{NoNames: true}).Names([]byte(strings.Repeat("s", 32)), nil)
	if err != nil {
		t.Fatal(err)
	}
	key := func(slot identity.SlotKey, app, system, kind, place, form, name string) string {
		t.Helper()
		got, err := privateExtensionKey(names, slot, app, system, kind, place, form, name)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	const app = "0123456789abcdef"
	other := identity.SlotKey(strings.Repeat("c", 64))
	shop := key(identity.Host, app, "shopware", "plugin", "custom-plugins", "", "Alpha")
	if shop != key(identity.Host, app, "shopware", "plugin", "static-plugins", "", "Alpha") {
		t.Fatal("one Shopware plugin split by location")
	}
	seen := map[string]bool{}
	for _, id := range []string{
		shop,
		key(other, app, "shopware", "plugin", "custom-plugins", "", "Alpha"),
		key(identity.Host, "0123456789abcdee", "shopware", "plugin", "custom-plugins", "", "Alpha"),
		key(identity.Host, app, "shopware", "app", "apps", "", "Alpha"),
		key(identity.Host, app, "shopware", "plugin", "custom-plugins", "", "alpha"),
		key(identity.Host, app, "wordpress", "plugin", "plugins", "folder", "Alpha"),
		key(identity.Host, app, "wordpress", "plugin", "mu-plugins", "folder", "Alpha"),
		key(identity.Host, app, "wordpress", "plugin", "plugins", "folder", "Alpha.php"),
		key(identity.Host, app, "wordpress", "plugin", "plugins", "file", "Alpha.php"),
	} {
		digest := strings.TrimSuffix(strings.TrimPrefix(id, "hmac:"), ".php")
		if seen[digest] || !digestKey(digest) {
			t.Fatal("wrong or colliding extension identity")
		}
		seen[digest] = true
	}
}

func TestCMSPrivateFieldBindings(t *testing.T) {
	for _, tc := range []struct{ system, kind, place, form string }{
		{"wordpress", "plugin", "plugins", "file"},
		{"wordpress", "plugin", "plugins", "folder"},
		{"wordpress", "plugin", "mu-plugins", "file"},
		{"wordpress", "theme", "themes", ""},
		{"shopware", "plugin", "custom-plugins", ""},
		{"shopware", "app", "apps", ""},
	} {
		t.Run(tc.place+tc.form, func(t *testing.T) {
			prefix := "app:0123456789abcdef/cms/" + tc.system + "/"
			component := func(name, key, ref string, extra ...bom.Property) bom.Component {
				c := bom.Component{Type: "library", Name: name, Version: "1.2.3", BOMRef: prefix + tc.place + "/" + ref, Properties: []bom.Property{
					{Name: detect.PropCMS, Value: tc.system}, {Name: detect.PropExtensionKind, Value: tc.kind},
					{Name: detect.PropExtensionKey, Value: key}, {Name: detect.PropExtensionPlace, Value: tc.place},
					{Name: detect.PropExtensionHeader, Value: "true"},
				}}
				if tc.form != "" {
					c.Properties = append(c.Properties, bom.Property{Name: detect.PropExtensionForm, Value: tc.form})
				}
				c.Properties = append(c.Properties, extra...)
				return c
			}
			valid := func(c bom.Component, modern, hidden bool) bool {
				return validChild(c, tc.system, prefix, map[string]bool{}, modern, hidden)
			}
			suffix := ""
			if tc.form == cms.FormFile {
				suffix = ".php"
			}
			digest := strings.Repeat("b", 64)
			key := "hmac:" + digest + suffix
			private := component(key, key, key)
			if !valid(private, true, true) || valid(private, true, false) || valid(private, false, false) {
				t.Fatal("private marker in the wrong mode")
			}
			for _, name := range []string{"LocalExtension" + suffix, digest + suffix} {
				open := component(name, name, name)
				if !valid(open, true, false) || !valid(open, false, false) || valid(open, true, true) {
					t.Fatal("legacy extension crossed disclosure modes")
				}
				for _, c := range []bom.Component{component(name, key, key), component(key, name, key), component(key, key, name)} {
					if valid(c, true, true) {
						t.Fatal("mixed extension fields")
					}
				}
			}
			for _, bad := range []string{"hmac:" + strings.Repeat("0", 64), "hmac:" + strings.ToUpper(digest), "hmac:" + digest[1:], "hmac:" + digest + "f", "hmac:" + digest + ".php"} {
				name := bad + suffix
				if valid(component(name, name, name), true, true) {
					t.Fatal("malformed private identifier")
				}
			}
			if suffix != "" && valid(component("hmac:"+digest, "hmac:"+digest, "hmac:"+digest), true, true) {
				t.Fatal("file without suffix")
			}
			for _, p := range []bom.Property{
				{Name: detect.PropComposerName, Value: "synthetic/shop"},
				{Name: detect.PropComposerName, Value: ""},
				{Name: detect.PropUpdateURI, Value: "https://private.example.test"},
				{Name: detect.PropUpdateURI, Value: ""},
				{Name: detect.PropInstallerName, Value: "LocalExtension"},
				{Name: detect.PropShopwarePluginClass, Value: "LocalExtension"},
			} {
				if valid(component(key, key, key, p), true, true) {
					t.Fatal("accepted private companion", p.Name)
				}
			}
			private.Purl = "pkg:composer/synthetic/shop"
			if valid(private, true, true) {
				t.Fatal("extension PURL accepted")
			}
		})
	}
}

func TestCMSPrivateContainerAdapter(t *testing.T) {
	r := newRoot(t)
	slot := identity.SlotKey(strings.Repeat("b", 64))
	hexName := strings.Repeat("a", 64)
	r.file("/var/www/blog/wp-includes/version.php", "<?php\n$wp_version = '6.6.1';\n")
	r.file("/var/www/blog/wp-content/mu-plugins/local.php", "<?php\n")
	r.dir("/var/www/blog/wp-content/plugins/" + hexName)
	r.file("/var/www/shop/composer.lock", `{"packages":[{"name":"shopware/core","version":"6.7.16"}]}`)
	r.file("/var/www/shop/custom/plugins/Alpha/composer.json", `{"name":"synthetic/shop","type":"shopware-platform-plugin","version":"1.2.3"}`)
	r.file("/var/www/shop/custom/apps/Alpha/manifest.xml", "<manifest><meta><name>Alpha</name><version>1.2.3</version></meta></manifest>")
	for _, hidden := range []bool{false, true} {
		cfg := &config.Config{NoNames: hidden}
		names, err := cfg.Names([]byte(strings.Repeat("s", 32)), nil)
		if err != nil {
			t.Fatal(err)
		}
		result, files := r.find(Options{Slot: slot})
		l, inv, _ := assembleAt(files, &result, cfg, Stamp{}, false)
		if err := instancesAt(names, slot, result.Applications, &inv); err != nil {
			t.Fatal(err)
		}
		place := readers.Place{Slot: slot}
		for _, a := range result.Applications {
			place.Applications = append(place.Applications, registeredApplication(a, false))
		}
		adapters := bindCMS(readers.Adapters{}, place, &inv)
		seen := map[string]string{}
		for i, a := range place.Applications {
			system := l.Applications[i].CMS[0]
			read := adapters.WordPress
			if system == "shopware" {
				read = adapters.Shopware
			}
			got := read(contract.Input{Slot: slot, ApplicationKey: a.Key, Application: a.Dir})
			id := "container:" + string(slot) + "/cms:" + a.Key + ":" + system
			target := detect.Target{ID: id, Kind: "cms_extensions", RefPrefix: id + "/"}
			for _, c := range got.Components {
				extensions := []bom.Component{c}
				if c.Type == "application" {
					extensions = c.Components
				}
				for _, ext := range extensions {
					seen[property(ext, detect.PropExtensionPlace)] = ext.Name
					if strings.HasPrefix(ext.Name, "hmac:") != hidden || hidden && property(ext, detect.PropComposerName) != "" {
						t.Fatal("wrong adapter disclosure")
					}
				}
				bindSlot(&c, variantPrefix(id, c), string(slot), 1)
				if !validVariant(c, target, map[string]int{string(slot): 1}, map[string]bool{}, names) {
					t.Fatal("invalid slot variant", system)
				}
			}
		}
		if len(seen) != 4 || !strings.HasSuffix(seen["mu-plugins"], ".php") || (seen["plugins"] == hexName) == hidden || (seen["apps"] == seen["custom-plugins"]) == hidden {
			t.Fatal("missing or conflated extension", hidden, seen)
		}
	}
}

// Recompute the manifest hash after a successful read. Reopening for a
// preview or a retry must catch the plaintext inside the nested WP core.
func TestCMSPrivateReload(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/blog/wp-includes/version.php", "<?php\n$wp_version = '6.6.1';\n")
	r.dir("/var/www/blog/wp-content/plugins/LocalExtension")
	store, cfg := generation(t)
	cfg.NoNames = true
	a, budget, err := store.Begin(false, readers.NewBudget())
	if err != nil {
		t.Fatal(err)
	}
	s := Scan{Store: store, Config: cfg, Attempt: a, Budget: budget, Files: fsaccess.OS{}, Root: r.root, IsPerson: func(uint32) bool { return false }}
	if _, err := s.Run(""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Begin(true, readers.NewBudget()); err != nil {
		t.Fatal(err)
	}
	store.Now = time.Now().UTC()
	if _, err := store.Load(cfg); err != nil {
		t.Fatal(err)
	}
	rewriteInventory(t, store, func(_ *list, inv *inventory) {
		c := &inv.Components[0].Components[0].Components[0]
		c.Name = "LocalExtension"
	})
	if _, err := store.Load(cfg); err == nil {
		t.Fatal("plaintext accepted on replay")
	}
}
