package config

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

func TestSelection042AndVeto(t *testing.T) {
	old, err := Parse([]byte(valid))
	if err != nil || len(old.EffectiveCollect()) != 9 || old.NoNames || !old.Enabled("packages") || old.Enabled("future") {
		t.Fatalf("0.4.2 default: %v %v", old, err)
	}
	for extra, want := range map[string][]string{
		`"collect":[]`: {},
		`"collect":["ports","applications","cms"],"discovery_off":true,"discovery_cms_off":true`: {"applications", "ports"},
		`"discovery_cms_off":true,"discovery_off":true,"collect":["cms","applications"]`:         {"applications"},
		`"discovery_off":true,"discovery_cms_off":true`:                                          {"applications", "containers", "runtimes", "tools", "programs", "processes", "resources", "ports"},
		`"collect":["cms","applications"],"discovery_cms_off":true`:                              {"applications"},
	} {
		c, err := Parse([]byte("{" + extra + "," + valid[1:]))
		if err != nil || !slices.Equal(c.EffectiveCollect(), want) || c.EffectiveCollect() == nil || !c.Enabled("os") || !c.Enabled("packages") {
			t.Fatalf("%s: %v %v", extra, c, err)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Parse(raw)
		if err != nil || !slices.Equal(again.EffectiveCollect(), want) {
			t.Fatalf("round trip: %v %v", again, err)
		}
	}
}

func TestConfiguredSelection(t *testing.T) {
	configured := Application{Service: "configured"}
	found := Application{Discovered: true}
	for _, collect := range [][]string{nil, {}, {"cms"}, {"applications"}} {
		for _, off := range []bool{false, true} {
			for _, apps := range [][]Application{nil, {found}, {configured}, {found, configured}} {
				c := Config{Collect: collect, DiscoveryOff: off, Applications: apps}
				allowed := collect == nil || slices.Contains(collect, "applications")
				manual := allowed && slices.ContainsFunc(apps, func(a Application) bool { return a.Service == "configured" })
				automatic := allowed && !off
				if c.Enabled("applications") != automatic || c.CheckApplication(found) != automatic ||
					c.HasConfiguredApplications() != manual || c.ConfiguredOnly() != (manual && !automatic) ||
					slices.Contains(c.EffectiveCollect(), "applications") != (manual || automatic) {
					t.Fatalf("wrong scope for collect=%#v off=%t apps=%v", collect, off, apps)
				}
			}
		}
	}
}

func TestRejectAmbiguousSelection(t *testing.T) {
	for _, extra := range []string{
		`"collect":["unknown"]`, `"collect":["cms","cms"]`, `"no_names":null`, `"collect":null`,
		`"no_names":true,"no_nameſ":false`, `"no_names":true,"NO_NAMES":false`, `"collect":[],"collect":["tools"]`,
		`"discovery_off":true,"discovery_off":false`, `"discovery_cms_off":"false"`, `"qzmark":true`,
	} {
		if _, err := Parse([]byte("{" + extra + "," + valid[1:])); err == nil || strings.Contains(err.Error(), "qzmark") {
			t.Fatalf("%s: %v", extra, err)
		}
	}
}

func TestSingleNamePolicy(t *testing.T) {
	for _, flags := range []string{`"no_names":true,"discovery_no_labels":false`, `"no_names":false,"discovery_no_labels":true`} {
		cfg, err := Parse([]byte("{" + flags + "," + valid[1:]))
		if err != nil {
			t.Fatal(err)
		}
		p, err := cfg.Names(bytes.Repeat([]byte{1}, 32), nil)
		if err != nil {
			t.Fatal(err)
		}
		app, err := p.Local(identity.Application, identity.Host, "/opt/example", identity.Verified)
		service, serviceErr := p.Local(identity.Service, identity.Host, "example", identity.Verified)
		if err != nil || serviceErr != nil || app.Label != "" || (service.Label == "") != cfg.NoNames {
			t.Fatalf("wrong labels for %s", flags)
		}
	}
}
