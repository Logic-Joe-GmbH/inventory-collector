package discover

import (
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

func TestCMSOnlyBindings(t *testing.T) {
	cfg := &config.Config{Collect: []string{"cms"}}
	for _, mode := range []string{"same-short", "key", "instance", "extra", "foreign", "unbound", "multiple", "inactive", "failed", "partial", "truncated"} {
		t.Run(mode, func(t *testing.T) {
			result := Result{Containers: ContainersNotCollected}
			l, inv, obs := assemble(nil, &result, cfg, Stamp{})
			l.KeyID = testPolicy().KeyID()
			for i, k := range []string{"abcdef1234567890", "abcdef1234567891"} {
				inst := identity.InstanceKey(strings.Repeat([]string{"a", "b"}[i], 64))
				if mode == "key" {
					k = "abcdef1234567890"
				}
				if mode == "instance" {
					inst = identity.InstanceKey(strings.Repeat("a", 64))
				}
				l.Applications = append(l.Applications, listEntry{Key: k, Instance: inst, Label: "app-abcdef", CMS: []string{"wordpress"}})
				inv.Components = append(inv.Components, bom.Component{})
				inv.Targets = append(inv.Targets, detect.Target{ID: "cms:" + k + ":wordpress", Kind: detect.KindCMSExtensions, RefPrefix: "app:" + k + "/cms/wordpress/", Status: "read"})
			}
			if mode == "failed" {
				inv.Targets[0].Status = "unreadable"
			}
			restrictCMS(&l, &inv)
			c := &inv.Components[0]
			switch mode {
			case "extra":
				c.Properties = append(c.Properties, bom.Property{Name: detect.PropApplicationLabel, Value: c.Name})
			case "foreign":
				c.Components = []bom.Component{{Type: "application", Name: "wordpress", BOMRef: "app:abcdef1234567891/cms/wordpress", Properties: []bom.Property{
					{Name: detect.PropCMS, Value: "wordpress"}, {Name: detect.PropCMSRole, Value: "core"},
				}}}
			case "unbound":
				inv.Targets = inv.Targets[1:]
			case "multiple":
				l.Applications[0].CMS = append(l.Applications[0].CMS, "shopware")
				inv.Targets = append(inv.Targets, detect.Target{ID: "cms:abcdef1234567890:shopware", Kind: detect.KindCMSExtensions, RefPrefix: c.BOMRef + "/cms/shopware/", Status: "read"})
			case "inactive":
				inv.Targets[0].Status = "not_collected"
			case "partial", "truncated":
				inv.Targets[0].Status = mode
				inv.Targets[0].Skipped = 1
			}
			found, err := validate(cfg, l, inv, obs)
			switch mode {
			case "same-short", "partial", "truncated":
				if err != nil || len(found.Document.Components) != 2 || len(found.Applications) != 0 {
					t.Fatal("short names merged or counted as applications", err)
				}
			case "inactive", "failed":
				if err != nil || len(found.Document.Components) != 1 || mode == "failed" && found.CopyFailed != 1 {
					t.Fatal("inactive parent or lost gap")
				}
			default:
				if err == nil {
					t.Fatal("invalid binding accepted")
				}
			}
		})
	}
}

func TestCMSOnlyShopware(t *testing.T) {
	r := newRoot(t)
	r.file("/srv/store/composer.lock", `{"packages":[{"name":"shopware/core","version":"6.5.0"}],"packages-dev":[]}`)
	r.file("/srv/store/custom/plugins/Example/composer.json", `{"type":"shopware-platform-plugin","name":"example/plugin","version":"1.0.0"}`)
	got, fs := r.find(Options{AppsOff: true})
	for _, name := range fs.Opened() {
		if strings.HasSuffix(name, "/composer.lock") || strings.HasSuffix(name, "/composer.json") {
			t.Fatal("opened excluded Shopware metadata")
		}
	}
	if len(got.Applications) != 0 {
		t.Fatal("identified Shopware through excluded lock")
	}

	const key = "1234567890abcdef"
	const prefix = "app:" + key + "/cms/shopware/"
	a := listEntry{Key: key, Label: "app-123456", Instance: identity.InstanceKey(strings.Repeat("a", 64)), CMS: []string{"shopware"}}
	l := list{Applications: []listEntry{a}}
	target := detect.Target{ID: "cms:" + key + ":shopware", Kind: detect.KindCMSExtensions, RefPrefix: prefix, Status: "read"}
	inv := inventory{Targets: []detect.Target{target}, Components: []bom.Component{{}}}
	restrictCMS(&l, &inv)
	c := inv.Components[0]
	c.Components = []bom.Component{{Type: "library", Name: "Example", BOMRef: prefix + "custom-plugins/Example", Properties: []bom.Property{
		{Name: detect.PropCMS, Value: "shopware"}, {Name: detect.PropExtensionKey, Value: "Example"},
		{Name: detect.PropExtensionKind, Value: "plugin"}, {Name: detect.PropExtensionPlace, Value: "custom-plugins"},
		{Name: detect.PropExtensionHeader, Value: "true"},
	}}}
	check := func() bool {
		ok, err := structuralCMS(a, c, map[string]detect.Target{target.ID: target}, false)
		return ok && err == nil
	}
	if !check() {
		t.Fatal("positive Shopware control rejected")
	}
	kid := &c.Components[0]
	kid.Properties = append(kid.Properties, bom.Property{Name: detect.PropComposerName, Value: "example/plugin"})
	if check() {
		t.Fatal("unexpected Composer identity in structural CMS")
	}
}
