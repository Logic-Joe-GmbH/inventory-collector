package discover

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/observe"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/jslock"
)

// Rewrite both the manifest and the hash it covers so that the field
// validators have to catch a well-formed but hostile generation.
func rewriteInventory(t *testing.T, s Store, change func(*list, *inventory)) {
	t.Helper()
	file, g := Current(s.Dir)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(g, inventoryFile))
	if err != nil {
		t.Fatal(err)
	}
	var l list
	var inv inventory
	if !strict(data, &l) || !strict(body, &inv) {
		t.Fatal("bad fixture")
	}
	change(&l, &inv)
	body, err = json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	l.Inventory = ref(body)
	data, err = json.Marshal(l)
	if err != nil || os.WriteFile(file, data, 0640) != nil || os.WriteFile(filepath.Join(g, inventoryFile), body, 0640) != nil {
		t.Fatal("fixture rewrite")
	}
}

func TestRejectInvalidComposerCoordinate(t *testing.T) {
	s, cfg := generation(t)
	rewriteInventory(t, s, func(l *list, inv *inventory) {
		c := &inv.Components[0].Components[0]
		c.Name = "bad vendor/package"
		c.BOMRef = "app:" + l.Applications[0].Key + "/composer/" + c.Name + "@" + c.Version
		c.Purl = bom.Purl("composer", "bad vendor", "package", c.Version, nil)
	})
	if _, err := s.Load(cfg); err == nil {
		t.Fatal("invalid composer vendor accepted")
	}
}

func TestRejectKeyLikeLabel(t *testing.T) {
	s, cfg := generation(t)
	rewriteInventory(t, s, func(l *list, inv *inventory) {
		a, c := &l.Applications[0], &inv.Components[0]
		a.Label = strings.Repeat("a", 16)
		c.Name = a.Label
		for i, p := range c.Properties {
			if p.Name == detect.PropApplicationLabel {
				c.Properties[i].Value = a.Label
			}
		}
	})
	if _, err := s.Load(cfg); err == nil {
		t.Fatal("opaque key accepted as label")
	}
}

func TestAttemptChangesDuringDecode(t *testing.T) {
	s, cfg := generation(t)
	changed := false
	_, err := s.loadUsing(cfg, func(cfg *config.Config, name string, lb, ib, ob []byte) (Found, error) {
		f, err := s.decode(cfg, name, lb, ib, ob)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = s.Begin(false, readers.NewBudget()); err != nil {
			t.Fatal(err)
		}
		changed = true
		return f, nil
	})
	if !changed || err == nil {
		t.Fatal("attempt change ignored")
	}
}

func TestActivationIsClaimedOnce(t *testing.T) {
	dir := t.TempDir()
	activation := strings.Repeat("e", 32)
	if !Claim(dir, activation) || Claim(dir, activation) {
		t.Fatal("claim accepted more or less than once")
	}
}

func TestRejectFutureGeneration(t *testing.T) {
	s, cfg := generation(t)
	s.Now = s.Now.Add(-time.Minute)
	if _, err := s.Load(cfg); err == nil {
		t.Fatal("future generation accepted")
	}
}

func TestMountNameUsesIdentityPolicy(t *testing.T) {
	cfg := &config.Config{}
	_, _, o := assemble(nil, &Result{}, cfg, Stamp{})
	o.Targets[1].Status = "read"
	o.Resources = &observe.Resources{Cores: 1, Filesystems: []observe.Filesystem{{Type: "ext4", Mount: "/var/log"}}}
	if !validObservationSlots(cfg, o, nil, testPolicy()) {
		t.Fatal("public mount rejected")
	}
	o.Resources.Filesystems[0].Mount = "/srv/private"
	if validObservationSlots(cfg, o, nil, testPolicy()) {
		t.Fatal("unproved mount accepted")
	}
}

func TestPrivatePackageCheckedAgain(t *testing.T) {
	key := strings.Repeat("b", 64)
	prefix := "app:0123456789abcdef/npm/"
	c := bom.Component{Name: "private", Type: "library", Version: "2.4.0-rc.3", BOMRef: prefix + key + "/" + key, Properties: []bom.Property{{Name: detect.PropInstanceKey, Value: key}}}
	valid := func() bool { return validChild(c, "npm", prefix, map[string]bool{}, true, true) }
	if !valid() {
		t.Fatal("private release lost")
	}
	c.Version = "1.0.0-beta-privatebait"
	if valid() {
		t.Fatal("private version accepted")
	}
	c.Version = "1.0.0"
	c.Name = "privatebaitnpm"
	c.Purl = bom.NpmPurl(c.Name, c.Version)
	if valid() {
		t.Fatal("private name accepted")
	}
	if !validChild(c, "npm", prefix, map[string]bool{}, true, false) {
		t.Fatal("valid open name rejected")
	}
}

func TestToolNamesAndCargoMetadata(t *testing.T) {
	key := strings.Repeat("c", 64)
	c := bom.Component{Type: "application", Name: key, Version: "2.2.0"}
	if !validPackage(c, "npm", key, false) || validPackage(c, "npm", key, true) {
		t.Fatal("unproven home tool")
	}
	c.Name = "private"
	if !validPackage(c, "npm", key, true) {
		t.Fatal("lost private release")
	}
	c = bom.Component{Type: "library", Name: "demo", Version: "2.2.0+zstd.1.6.0", BOMRef: "cargo/" + key + "@2.2.0+zstd.1.6.0", Purl: "pkg:cargo/demo@2.2.0%2Bzstd.1.6.0"}
	if !validCargo(c, "cargo/", false) {
		t.Fatal("encoded build metadata rejected")
	}
	c.Purl = "pkg:cargo/demo@2.2.0+zstd.1.6.0"
	if validCargo(c, "cargo/", false) {
		t.Fatal("unencoded build metadata accepted")
	}
}

func TestHomeToolsCannotUseApplicationDisclosure(t *testing.T) {
	key := strings.Repeat("c", 64)
	pkg := strings.Repeat("d", 64)
	c := bom.Component{Type: "application", Name: "privatebaittool", Version: "1.2.3", Purl: "pkg:pypi/privatebaittool@1.2.3", BOMRef: "tools:pipx/" + key + "/" + pkg, Properties: []bom.Property{{Name: detect.PropInstanceKey, Value: key}, {Name: "secmon:install-place", Value: "person"}}}
	valid := func() bool { return validTree(c, "tools:pipx/", "tools", false, 1, map[string]bool{}, testPolicy()) }
	if valid() {
		t.Fatal("unproved home package accepted")
	}
	c.Properties[1].Value = "opt"
	if !valid() {
		t.Fatal("system package rejected")
	}
	c.Properties[1].Value = "person"
	c.Name, c.Purl = pkg, ""
	if !valid() {
		t.Fatal("opaque home package rejected")
	}
}

func TestPrivateMavenReference(t *testing.T) {
	key, id := strings.Repeat("a", 64), strings.Repeat("c", 64)
	prefix := "java_archives:" + key + "/"
	c := bom.Component{Type: "library", Name: "private", Version: "1.2.3", BOMRef: prefix + id + "@1.2.3", Properties: []bom.Property{{Name: detect.PropInstanceKey, Value: key}}}
	valid := func() bool { return validTree(c, prefix, "java_archives", true, 1, map[string]bool{}, testPolicy()) }
	if !valid() {
		t.Fatal("valid archive lost")
	}
	c.BOMRef = prefix + "privatebait@1.2.3"
	if valid() {
		t.Fatal("name in opaque reference")
	}
	c.Name, c.Group = "privatebait", "org.apache.logging.log4j.bait"
	c.BOMRef = prefix + c.Group + "/" + c.Name + "@1.2.3"
	c.Purl = "pkg:maven/" + c.Group + "/" + c.Name + "@1.2.3"
	if valid() {
		t.Fatal("prefix treated as public group")
	}
}

func TestPrivateCMSExtensionBindings(t *testing.T) {
	for _, system := range []string{"typo3", "drupal", "magento", "joomla", "shopware5", "firstspirit"} {
		t.Run(system, func(t *testing.T) {
			key := strings.Repeat("b", 64)
			prefix := "app:0123456789abcdef/cms/" + system + "/"
			valid := func(name, extension, ref string, hidden bool) bool {
				c := bom.Component{Type: "library", Name: name, Version: "1.2.3", BOMRef: prefix + "plugins/" + ref, Properties: []bom.Property{
					{Name: detect.PropCMS, Value: system}, {Name: detect.PropExtensionKind, Value: "plugin"}, {Name: detect.PropExtensionKey, Value: extension}, {Name: detect.PropExtensionPlace, Value: "plugins"}, {Name: detect.PropExtensionHeader, Value: "true"}}}
				if system == "drupal" {
					c.Version = "8.x-1.2-rc3"
				}
				return validChild(c, system, prefix, map[string]bool{}, true, hidden)
			}
			if !valid(key, key, key, true) {
				t.Fatal("hidden extension rejected")
			}
			for _, bad := range []string{"privatebait", strings.Repeat("a", 64), strings.Repeat("A", 64), strings.Repeat("0", 64)} {
				if valid(bad, key, key, true) || valid(key, bad, key, true) || valid(key, key, bad, true) {
					t.Fatal("unbound extension identifier")
				}
			}
			for _, bad := range []string{"privatebait", strings.Repeat("A", 64), strings.Repeat("0", 64)} {
				if valid(bad, bad, bad, true) {
					t.Fatal("non-key accepted")
				}
			}
			if valid("privatebait", "privatebait", "privatebait", false) == (system == "firstspirit") {
				t.Fatal("wrong open-mode policy")
			}
			if system == "firstspirit" {
				for _, name := range []string{"Formcentric", "BasicWorkflows"} {
					if !valid(name, name, name, true) {
						t.Fatal("lost public module")
					}
				}
			}
		})
	}
}

func TestRegistryDevelopmentAndPythonReleases(t *testing.T) {
	key := strings.Repeat("e", 64)
	prefix := "app:0123456789abcdef/"
	for format, marker := range map[string]string{"npm": "cdx:npm:package:development", "composer": "cdx:composer:package:isDevRequirement"} {
		base := prefix + format + "/"
		c := bom.Component{Type: "library", Scope: "excluded", Name: "private", Version: "1.2.3", BOMRef: base + key + "/" + key, Properties: []bom.Property{{Name: detect.PropInstanceKey, Value: key}, {Name: marker, Value: "true"}}}
		valid := func() bool { return validChild(c, format, base, map[string]bool{}, true, true) }
		if !valid() {
			t.Fatal(format, "lost dev dependency")
		}
		c.Scope = ""
		if valid() {
			t.Fatal("unbound development marker")
		}
		c.Scope = "excluded"
		c.Properties[1].Value = "privatebait"
		if valid() {
			t.Fatal("arbitrary development flag")
		}
	}
	base := prefix + "pypi/"
	c := bom.Component{Type: "library", Scope: "excluded", Name: "private", Version: "2!1.0rc1.post2.dev3", BOMRef: base + key + "/" + key, Properties: []bom.Property{{Name: detect.PropInstanceKey, Value: key}}}
	valid := func(hidden bool) bool { return validChild(c, "pypi", base, map[string]bool{}, true, hidden) }
	if valid(true) {
		t.Fatal("epoch outside private release policy")
	}
	c.Name = "demo"
	c.Purl = packagePURL("pypi", c.Name, c.Version)
	if !valid(false) {
		t.Fatal("missing epoch")
	}
	c.Name, c.Purl = "private", ""
	c.Version += " +privatebait"
	if valid(true) {
		t.Fatal("untrusted suffix")
	}
	c.Version = "1!1.2.3+privatebait"
	if valid(true) {
		t.Fatal("local release label")
	}
	c.Name = "demo"
	c.Purl = packagePURL("pypi", c.Name, c.Version)
	if !valid(false) {
		t.Fatal("open local release")
	}
}

func TestPrivatePackageVersionRoundTrip(t *testing.T) {
	names, err := (&config.Config{NoNames: true}).Names([]byte(strings.Repeat("s", 32)), nil)
	if err != nil {
		t.Fatal(err)
	}
	in := contract.Input{Names: names}
	key := strings.Repeat("b", 64)
	for kind, listed := range map[string]string{"npm": "express", "pypi": "requests", "composer": "symfony/http-foundation"} {
		base := "app:0123456789abcdef/" + kind + "/"
		for _, proven := range []bool{false, true} {
			name := listed
			if !proven {
				name = "syntheticbait"
				if kind == "composer" {
					name = "synthetic/vendorbait"
				}
			}
			for _, version := range []string{"1.2.3", "1.2.3-rc.2", "dev-privatebait", "1.0+privatebait", "1.0.0-beta-privatebait", strings.Repeat("9", 65)} {
				for _, unresolved := range []bool{false, true} {
					c := bom.Component{Type: "library", BOMRef: base + key + "/" + key, Properties: []bom.Property{{Name: detect.PropInstanceKey, Value: key}}}
					got := in.ApplicationPackage(c, kind, name, version, proven, unresolved)
					if !validChild(got, kind, base, map[string]bool{}, true, true) {
						t.Fatal("reader and sender disagree", kind, version, proven, unresolved, got)
					}
					raw, err := json.Marshal(got)
					if err != nil || strings.Contains(string(raw), "bait") {
						t.Fatal("leaked package field", kind)
					}
					if contract.ValidPrivateVersion(version) {
						continue
					}
					if got.Version != "" || strings.Contains(string(raw), version) {
						t.Fatal("version survived", version)
					}
					forged := got
					forged.Version = version
					if proven {
						forged.Purl = packagePURL(kind, listed, version)
					}
					if validChild(forged, kind, base, map[string]bool{}, true, true) {
						t.Fatal("forged private release accepted")
					}
					got.Properties = append(got.Properties, bom.Property{Name: detect.PropUnresolvedVersion, Value: version})
					if validChild(got, kind, base, map[string]bool{}, true, true) {
						t.Fatal("forged unresolved release accepted")
					}
				}
			}
		}
	}
}

func TestContainerComposerBundleProjection(t *testing.T) {
	const app = "0123456789abcdef"
	const base = "app:" + app + "/composer/"
	for _, hidden := range []bool{false, true} {
		names, err := (&config.Config{NoNames: hidden}).Names([]byte(strings.Repeat("s", 32)), nil)
		if err != nil {
			t.Fatal(err)
		}
		slot, err := names.Slot("compose", "project", "service")
		if err != nil {
			t.Fatal(err)
		}
		key := string(slot)
		id := "container:" + key + "/lockfile:" + app + ":composer"
		target := detect.Target{ID: id, Kind: "lockfile", RefPrefix: id + "/"}
		for _, kind := range []string{"ibexa-bundle", "ezplatform-bundle"} {
			pkg := jslock.Package{Name: "vendor/addon", Version: "1.0.0", Kind: kind}
			c, ok := jslock.Component(contract.Input{Names: names, Slot: slot}, pkg, "composer", "/app/composer.lock", "")
			if !ok {
				t.Fatal("package rejected")
			}
			c.BOMRef = "app:" + app + "/" + c.BOMRef
			props, ok := properties(c)
			if !ok || !hidden && props[detect.PropComposerType] != kind || hidden && props[detect.PropComposerType] != "" {
				t.Fatal("incorrect type projection")
			}
			accepted := func(row bom.Component) bool {
				bindSlot(&row, variantPrefix(id, row), key, 1)
				return validVariant(row, target, map[string]int{key: 1}, map[string]bool{}, names)
			}
			if !accepted(c) {
				t.Fatal("reader and sender disagree", kind, hidden)
			}
			for _, prop := range []bom.Property{
				{Name: detect.PropComposerType, Value: kind},
				{Name: detect.PropInstallerName, Value: "bait"},
				{Name: detect.PropShopwarePluginClass, Value: "Example"},
				{Name: "secmon:extra", Value: "bait"},
			} {
				bad := c
				bad.Properties = append(append([]bom.Property{}, c.Properties...), prop)
				if accepted(bad) {
					t.Fatal("unexpected Composer property", prop.Name)
				}
			}
			if hidden {
				continue
			}
			c.Properties[1].Value = "composer-plugin"
			if accepted(c) {
				t.Fatal("unrelated Composer type")
			}
			c.Properties[1].Value = kind
			c.Name = "express"
			c.Purl = packagePURL("npm", c.Name, c.Version)
			c.BOMRef = strings.Replace(c.BOMRef, base, "app:"+app+"/npm/", 1)
			if validChild(c, "npm", "app:"+app+"/npm/", map[string]bool{}, true, false) {
				t.Fatal("Composer type on npm package")
			}
		}
	}
}

func TestLegacyComposerPackageRequiresOpenNames(t *testing.T) {
	root := newRoot(t)
	const name = "synthetic/private-billing"
	root.file("/var/www/demo/composer.lock", `{"packages":[{"name":"`+name+`","version":"1.2.3"}],"packages-dev":[]}`)
	result, files := root.find(Options{})
	_, inv, _ := assemble(files, &result, &config.Config{}, Stamp{})
	if len(inv.Components) != 1 || len(inv.Components[0].Components) != 1 {
		t.Fatal("expected one legacy detect package")
	}
	app := inv.Components[0]
	child := app.Components[0]
	props, ok := properties(child)
	if !ok || props[detect.PropInstanceKey] != "" || child.Name != name {
		t.Fatal("expected a named package without an instance key")
	}
	// The same complete coordinate must fail solely because of no_names.
	accepted := func(hidden bool) bool {
		return validChild(child, "composer", app.BOMRef+"/composer/", map[string]bool{}, true, hidden)
	}
	if !accepted(false) {
		t.Fatal("open legacy package rejected")
	}
	if accepted(true) {
		t.Fatal("legacy package disclosed under no_names")
	}
}
