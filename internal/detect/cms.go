package detect

import (
	"errors"
	"io/fs"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/cms"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

// cmsComponents reports the installations of CMS of a found application from the file the
// discovery wrote: the core of WordPress (from its version file) with its extensions nested,
// the extensions of Shopware under the application (its core is the package shopware/core of
// the lockfile), and one target cms_extensions per installation. The run reads that file, never
// the application.
//
// An application from a list before version 3 has no target: that list says nothing about CMS.
// With discovery_cms_off, a core the lockfile names gets the target not_collected and nothing
// else. composer is what the lockfile of the application gave.
func cmsComponents(files fsaccess.FS, app config.Application, component *bom.Component, composer lockResult, headsOnly, off bool) []Target {
	if !app.Discovered || !app.CMSAware {
		return nil
	}
	target := func(system, status string, skipped int, reasons ...string) Target {
		return Target{
			ID: "cms:" + app.Service + ":" + system, Kind: KindCMSExtensions, Status: status,
			RefPrefix: cmsPrefix(app.Service, system), Skipped: skipped, Reasons: reasons,
		}
	}
	if off {
		var targets []Target
		for _, system := range coresOfLockfile(composer) {
			targets = append(targets, target(system, StatusNotCollected, 0))
		}
		return targets
	}
	if len(app.CMS) == 0 {
		return nil
	}
	file, status := readCMSFile(files, app.CMSFile)
	installations := map[string]cms.Installation{}
	for _, installation := range file.Installations {
		installations[installation.CMS] = installation
	}
	var targets []Target
	for _, system := range app.CMS {
		installation, known := installations[system]
		switch {
		case status != StatusRead:
			targets = append(targets, target(system, status, 0))
			continue
		case !known:
			targets = append(targets, target(system, StatusInvalid, 0))
			continue
		}
		prefix := cmsPrefix(app.Service, system)
		extensions := make([]bom.Component, 0, len(installation.Extensions))
		for _, extension := range installation.Extensions {
			extensions = append(extensions, extensionComponent(prefix, system, extension))
		}
		state, skipped, reasons := installation.Status, installation.Skipped, installation.Reasons
		if headsOnly {
			// Found applications go out without what lies below them: not read, counted.
			state, skipped, extensions = StatusTruncated, skipped+len(extensions), nil
		}
		if system == cms.Shopware && composer.Status != StatusRead && state == StatusRead {
			// The core of Shopware is the package of the lockfile; without it nothing is complete.
			state, reasons = StatusPartial, []string{cms.ReasonCoreUnreadable}
		}
		switch {
		case system == cms.WordPress && installation.Core != nil:
			component.Components = append(component.Components, bom.Component{
				Type: "application", BOMRef: cmsCoreRef(app.Service, system), Name: system, Version: installation.Core.Version,
				Properties: []bom.Property{{Name: PropCMS, Value: system}, {Name: PropCMSRole, Value: "core"}},
				Components: extensions,
			})
		default:
			component.Components = append(component.Components, extensions...)
		}
		targets = append(targets, target(system, state, skipped, reasons...))
	}
	return targets
}

func cmsPrefix(service, system string) string  { return "app:" + service + "/cms/" + system + "/" }
func cmsCoreRef(service, system string) string { return "app:" + service + "/cms/" + system }

// readCMSFile reads the file of extensions; the status says what became of it.
func readCMSFile(files fsaccess.FS, path string) (cms.File, string) {
	data, err := fsaccess.ReadLimited(files, path, cms.MaxFileBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return cms.File{}, StatusAbsent
	case errors.Is(err, fsaccess.ErrTooLarge):
		return cms.File{}, StatusTooLarge
	case err != nil:
		return cms.File{}, StatusUnreadable
	}
	file, err := cms.Decode(data)
	if err != nil {
		return cms.File{}, StatusInvalid
	}
	return file, StatusRead
}

// extensionComponent: an extension with its name as found and its version; no package URL
// (the platform makes the key and decides on one).
func extensionComponent(prefix, system string, extension cms.Extension) bom.Component {
	header := "false"
	if extension.Header {
		header = "true"
	}
	properties := []bom.Property{
		{Name: PropCMS, Value: system},
		{Name: PropExtensionKind, Value: extension.Kind},
		{Name: PropExtensionKey, Value: extension.Name},
		{Name: PropExtensionPlace, Value: extension.Place},
		{Name: PropExtensionHeader, Value: header},
	}
	for _, fact := range [][2]string{{PropExtensionForm, extension.Form}, {PropUpdateURI, extension.UpdateURI}, {PropComposerName, extension.ComposerName}} {
		if fact[1] != "" {
			properties = append(properties, bom.Property{Name: fact[0], Value: fact[1]})
		}
	}
	return bom.Component{
		Type: "library", BOMRef: prefix + extension.Place + "/" + extension.Name,
		Name: extension.Name, Version: extension.Version, Properties: properties,
	}
}

// coresOfLockfile: the CMS whose core the lockfile names: WordPress for a package of type
// wordpress-core, Shopware for shopware/core or shopware/platform.
func coresOfLockfile(composer lockResult) []string {
	var wordpress, shopware bool
	for _, dep := range composer.Dependencies {
		name := strings.ToLower(dep.Name)
		wordpress = wordpress || dep.ComposerType == "wordpress-core"
		shopware = shopware || name == "shopware/core" || name == "shopware/platform"
	}
	var systems []string
	if wordpress {
		systems = append(systems, cms.WordPress)
	}
	if shopware {
		systems = append(systems, cms.Shopware)
	}
	return systems
}
