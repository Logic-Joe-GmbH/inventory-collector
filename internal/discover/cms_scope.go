package discover

import (
	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
)

// The effective selection includes manual applications even with discovery_off.
func cmsOnly(cfg *config.Config) bool {
	return cfg.Enabled("cms") && !cfg.Enabled("applications") && !cfg.HasConfiguredApplications()
}

func activeCMS(status string) bool {
	return status == detect.StatusRead || status == detect.StatusPartial || status == detect.StatusTruncated
}

// Build the technical parent from scratch after readers have finished. The
// local inventory and all senders use the same closed field set. Never let a
// second active directory or failed evidence turn into a complete CMS tree.
func restrictCMS(l *list, inv *inventory) {
	byID := map[string]*detect.Target{}
	for i := range inv.Targets {
		t := &inv.Targets[i]
		if t.Kind == detect.KindCMSExtensions {
			byID[t.ID] = t
		}
	}
	for i := range l.Applications {
		a := &l.Applications[i]
		a.Owner, a.Origin = "", ""
		c := &inv.Components[i]
		*c = bom.Component{
			Type: "application", BOMRef: "app:" + a.Key, Name: a.Label,
			Properties: []bom.Property{
				{Name: detect.PropApplicationKey, Value: a.Key},
				{Name: detect.PropInstanceKey, Value: string(a.Instance)},
				{Name: detect.PropDiscovered, Value: "true"},
			},
			Components: c.Components,
		}
		var active []*detect.Target
		for _, kind := range a.CMS {
			t := byID["cms:"+a.Key+":"+kind]
			if t == nil || t.Status == detect.StatusNotCollected {
				continue
			}
			if activeCMS(t.Status) {
				active = append(active, t)
			} else {
				t.Status = detect.StatusNotCollected
				l.CopyFailed++
			}
		}
		if len(active) > 1 {
			for _, t := range active {
				t.Status = detect.StatusNotCollected
			}
			c.Components = nil
			l.CopyFailed++
		}
	}
}

// A short name is only a display value. Callers check full key and instance
// uniqueness and consume each target exactly once, including empty results.
func structuralCMS(a listEntry, c bom.Component, targets map[string]detect.Target, hidden bool) (bool, error) {
	props, ok := properties(c)
	if !ok || len(props) != 3 || a.Label != "app-"+a.Key[:6] || a.Owner != "" || a.Origin != "" ||
		len(a.Kind) != 0 || a.Binding != "" || len(a.Direct) != 0 || len(a.CMS) == 0 || len(a.CMS) > 8 ||
		c.Type != "application" || c.BOMRef != "app:"+a.Key || c.Name != a.Label || c.Version != "" || c.Scope != "" || c.Purl != "" ||
		props[detect.PropApplicationKey] != a.Key || props[detect.PropInstanceKey] != string(a.Instance) || props[detect.PropDiscovered] != "true" {
		return false, invalid
	}
	var system, prefix string
	for _, kind := range a.CMS {
		id := "cms:" + a.Key + ":" + kind
		t, found := targets[id]
		if !found || t.Kind != detect.KindCMSExtensions || t.RefPrefix != c.BOMRef+"/cms/"+kind+"/" ||
			kind != "wordpress" && kind != "shopware" && !extraCMS.MatchString(kind) {
			return false, invalid
		}
		delete(targets, id)
		if t.Status == detect.StatusNotCollected {
			continue
		}
		if system != "" || !activeCMS(t.Status) {
			return false, invalid
		}
		system, prefix = kind, t.RefPrefix
	}
	refs := map[string]bool{}
	for _, kid := range c.Components {
		// Shopware 6 normally requires a lockfile. Even a modified local
		// generation must not project its Composer identity in this scope.
		for _, p := range kid.Properties {
			if p.Name == detect.PropComposerName {
				return false, invalid
			}
		}
		if system == "" || !validChild(kid, system, prefix, refs, true, hidden) {
			return false, invalid
		}
	}
	return system != "", nil
}
