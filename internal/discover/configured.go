package discover

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

// Only discovery can derive installation keys. Open configured services
// keep their original headers and non-JS lockfiles in the direct collector.
func configuredKinds(cfg *config.Config, app config.Application) []string {
	if app.Discovered || !cfg.CheckApplication(app) {
		return nil
	}
	if cfg.NoNames {
		return app.Kind
	}
	for _, kind := range app.Kind {
		if kind == "npm" || kind == "pnpm" {
			return []string{kind}
		}
	}
	return nil
}

func configuredApps(cfg *config.Config) bool {
	return slices.ContainsFunc(cfg.Applications, func(a config.Application) bool { return len(configuredKinds(cfg, a)) > 0 })
}

// Bind to the exact configured source without copying its path or service
// into the local list. The inventory never carries this digest on the wire.
func configuredID(entry config.Application) string {
	data, _ := json.Marshal(entry)
	return bom.Checksum(data)
}

func (f *finder) configured(cfg *config.Config, result *Result) map[string]string {
	bindings := map[string]string{}
	var total int64
	for _, a := range result.Applications {
		for _, id := range a.Files {
			total += id.Size
		}
	}
	for i, entry := range cfg.Applications {
		if !cfg.CheckApplication(entry) || entry.Discovered {
			continue
		}
		site := slices.IndexFunc(result.Applications, func(a Application) bool { return a.cmsSite == i+1 })
		kinds := configuredKinds(cfg, entry)
		if len(kinds) == 0 && site < 0 {
			continue
		}
		if site < 0 && len(result.Applications) >= maxApplications {
			result.Limited = true
			continue
		}
		logical := f.host(filepath.Clean(entry.Path))
		real, ok := f.resolve(logical)
		if site >= 0 {
			// Confirm the physical binding again. The CMS walk is independent
			// of the configured spelling and never supplies a second application.
			found := &result.Applications[site]
			if !ok || real == "/" {
				found.cmsSite = -1
				result.CopyFailed++
				continue
			}
			st, err := f.files.Stat(f.full(real))
			if err != nil || st.Dev != found.DirID.Dev || st.Ino != found.DirID.Ino {
				found.cmsSite = -1
				result.CopyFailed++
				continue
			}
			bindings[found.Key] = configuredID(entry)
			if len(kinds) == 0 {
				continue
			}
			// Until every configured file is verified, evaluate emits only
			// not_collected for those kinds. Never infer a different scope
			// from a failed lock or from gaps at neighbouring applications.
			found.Kind = slices.Clone(kinds)
			slices.Sort(found.Kind)
		} else if !ok || real == "/" || slices.ContainsFunc(result.Applications, func(a Application) bool { return a.Dir == real }) {
			result.CopyFailed++
			continue
		}
		dir, err := f.files.OpenDirNoFollow(f.rootDir(), real)
		if err != nil {
			result.CopyFailed++
			continue
		}
		source := configuredID(entry)
		entry.Kind = kinds
		app, ok := f.readConfigured(entry, logical, real, dir, &total)
		if dir.Close() != nil || !ok {
			result.CopyFailed++
			continue
		}
		if total > maxTotalBytes {
			result.Limited = true
			result.CopyFailed++
			continue
		}
		if site >= 0 {
			found := &result.Applications[site]
			if app.DirID != found.DirID {
				found.cmsSite = -1
				result.CopyFailed++
				continue
			}
			// Preserve the configured key and the original lockfile identity.
			delete(bindings, found.Key)
			app.CMS, app.Marker, app.cmsSite = found.CMS, found.Marker, found.cmsSite
			*found = app
		} else {
			result.Applications = append(result.Applications, app)
		}
		bindings[app.Key] = source
	}
	result.Applications = slices.DeleteFunc(result.Applications, func(a Application) bool { return a.cmsSite < 0 })
	return bindings
}
func (f *finder) readConfigured(entry config.Application, logical, real string, dir fsaccess.Dir, total *int64) (Application, bool) {
	info, err := dir.Info()
	if err != nil || !info.IsDir {
		return Application{}, false
	}
	instance, err := f.options.Names.Instance("application", identity.Host, real)
	if err != nil {
		return Application{}, false
	}
	key := legacyApplicationKey(f.options.Salt, logical)
	app := Application{Configured: true, Key: key, Label: "app-" + key[:6], Instance: instance, DirRoot: f.rootDir(), Dir: real, DirID: FileID{Dev: info.Dev, Ino: info.Ino}, Origin: OriginUnit, Owner: OwnerSystem, Lockfiles: map[string]string{}, Files: map[string]FileID{}}
	for _, root := range treeRoots {
		if within(logical, root.dir) {
			app.Origin = root.origin
			break
		}
	}
	if f.isPerson(info.UID) || f.personalAncestor(logical) || f.personalAncestor(real) {
		app.Owner = OwnerUser
	}
	for _, kind := range entry.Kind {
		name := config.LockfileNames[kind]
		st, err := dir.StatAt(name)
		if err != nil || !st.Mode.IsRegular() || st.Size > maxLockfileBytes || st.Nlink != 1 || st.Size > 1<<20 && st.Blocks*512*sparseFactor < st.Size {
			return Application{}, false
		}
		app.Kind = append(app.Kind, kind)
		app.Lockfiles[kind] = name
		app.Files[kind] = FileID{Dev: st.Dev, Ino: st.Ino, Size: st.Size}
		*total += st.Size
	}
	slices.Sort(app.Kind)
	return app, true
}

// Rebase only a verified configured JS lock onto its original service. The
// direct collector still supplies the system, environment and Composer data.
func (f *Found) configuredLock(service string, a listEntry, c bom.Component, known bool, t detect.Target) error {
	if len(a.Kind) != 1 || t.Kind != detect.KindLockfile {
		return invalid
	}
	old := "app:" + a.Key + "/"
	prefix := "app:" + service + "/"
	t.ID = "lockfile:" + service + ":" + a.Kind[0]
	t.RefPrefix = prefix + a.Kind[0] + "/"
	lock := detect.VerifiedLock{Target: t, Known: known}
	for _, child := range c.Components {
		if strings.HasPrefix(child.BOMRef, old+"cms/") {
			continue
		}
		child.BOMRef = prefix + strings.TrimPrefix(child.BOMRef, old)
		lock.Components = append(lock.Components, child)
	}
	for _, ref := range a.Direct {
		lock.Direct = append(lock.Direct, prefix+strings.TrimPrefix(ref, old))
	}
	if f.VerifiedJS == nil {
		f.VerifiedJS = map[string]detect.VerifiedLock{}
	}
	f.VerifiedJS[t.ID] = lock
	return nil
}

// Only called after validation of all prefixes, core and extension references.
// The open service keeps its original header, lockfiles and direct edges.
func (f *Found) configuredCMS(service string, c bom.Component, targets []detect.Target) {
	old := c.BOMRef + "/cms/"
	prefix := "app:" + service + "/cms/"
	site := detect.VerifiedSite{Targets: targets}
	for i := range site.Targets {
		t := &site.Targets[i]
		kind := strings.TrimSuffix(strings.TrimPrefix(t.RefPrefix, old), "/")
		t.ID = "cms:" + service + ":" + kind
		t.RefPrefix = prefix + kind + "/"
	}
	for _, child := range c.Components {
		if !strings.HasPrefix(child.BOMRef, old) {
			continue
		}
		child.BOMRef = prefix + strings.TrimPrefix(child.BOMRef, old)
		child.Components = slices.Clone(child.Components)
		for i := range child.Components {
			kid := &child.Components[i]
			kid.BOMRef = prefix + strings.TrimPrefix(kid.BOMRef, old)
		}
		site.Components = append(site.Components, child)
	}
	if f.VerifiedCMS == nil {
		f.VerifiedCMS = map[string]detect.VerifiedSite{}
	}
	f.VerifiedCMS[service] = site
}
