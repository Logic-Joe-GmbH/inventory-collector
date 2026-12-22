package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

var families = [...]string{"applications", "cms", "containers", "runtimes", "tools", "programs", "processes", "resources", "ports"}

// encoding/json normally lets the last value win, even with case variants.
// Reject ambiguous switches before they can re-enable a disabled family.
func validateSelection(data []byte, collect []string) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return errors.New("configuration: expected an object")
	}
	seen := map[string]bool{}
	for decoder.More() {
		key, err := decoder.Token()
		var value json.RawMessage
		if err != nil || decoder.Decode(&value) != nil {
			return errors.New("configuration: invalid field")
		}
		name := strings.ToLower(key.(string))
		// encoding/json folds the long s as well as ASCII case.
		name = strings.ReplaceAll(name, "ſ", "s")
		switch name {
		case "collect", "no_names", "discovery_off", "discovery_cms_off", "discovery_no_labels":
			if seen[name] || string(value) == "null" {
				return errors.New(name + ": duplicate or null switch")
			}
			seen[name] = true
		}
	}
	for i, name := range collect {
		if !slices.Contains(families[:], name) || slices.Contains(collect[:i], name) {
			return errors.New("collect: unknown or duplicate family")
		}
	}
	return nil
}

// CheckApplication preserves explicitly configured legacy targets when only
// the automatic finder was disabled. An explicit collect list also governs them.
func (c *Config) CheckApplication(app Application) bool {
	return (!app.Discovered || !c.DiscoveryOff) && (c.Collect == nil || slices.Contains(c.Collect, "applications"))
}

// Enabled applies legacy vetoes after selection. Direct OS and package
// readers are mandatory. Unknown families never inherit the default.
func (c *Config) Enabled(name string) bool {
	switch name {
	case "packages", "os":
		return true
	case "applications":
		if c.DiscoveryOff {
			return false
		}
	case "cms":
		if c.DiscoveryCMSOff {
			return false
		}
	}
	return slices.Contains(families[:], name) && (c.Collect == nil || slices.Contains(c.Collect, name))
}

// HasConfiguredApplications reports permission from the original entries,
// independent of which directories or lockfiles can actually be read.
func (c *Config) HasConfiguredApplications() bool {
	return slices.ContainsFunc(c.Applications, func(a Application) bool {
		return !a.Discovered && c.CheckApplication(a)
	})
}

// ConfiguredOnly distinguishes two scopes that share the same family on
// the wire. An excluded family has no scope, even with configured entries.
func (c *Config) ConfiguredOnly() bool {
	return c.DiscoveryOff && c.HasConfiguredApplications()
}

// EffectiveCollect describes both paths. Enabled still controls the finder.
func (c *Config) EffectiveCollect() []string {
	selected := []string{}
	for _, family := range families {
		if c.Enabled(family) || family == "applications" && c.ConfiguredOnly() {
			selected = append(selected, family)
		}
	}
	return selected
}

func (c *Config) Names(salt []byte, homes []string) (*identity.Policy, error) {
	return identity.New(salt, identity.Options{
		NoNames: c.NoNames, DiscoveryNoLabels: c.DiscoveryNoLabels, Homes: homes,
	})
}
