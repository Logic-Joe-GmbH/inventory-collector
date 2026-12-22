// Package detect reads the software state of a host from the files the
// configuration names and from a short fixed list. It searches nothing.
package detect

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

// Names of the properties the collector adds. They are part of the contract
// with the ingest interface.
const (
	PropSystem          = "secmon:system"
	PropEnvironment     = "secmon:environment"
	PropDirectKnown     = "secmon:direct-dependencies-known"
	PropDependencyScope = "secmon:dependency-scope"
	// PropInstanceKey tells several installations of one package apart, by the
	// same rule as the lockfile importers of the platform, never by version.
	PropInstanceKey = "secmon:instance-key"
	// PropUnresolvedVersion carries the version a lockfile states for a package
	// that does not come from a registry: it is not a release advisories refer to.
	PropUnresolvedVersion = "secmon:unresolved-version"
	// PropPackageOrigin is the property the CycloneDX importer of the platform reads.
	PropPackageOrigin    = "secmon:package-origin"
	PropOriginEvidence   = "secmon:origin-evidence"
	PropOriginRepository = "secmon:origin-repository"
	// PropPackageState: the package database names the package, but not as
	// installed and configured (half-configured, unpacked, …). Its version is
	// then not what runs; the platform takes no all-clear from it.
	PropPackageState   = "secmon:package-state"
	PropContainerNames = "secmon:container-names"
	// An application the command discover found has no system; the platform
	// assigns it by its key, stable on the host, and shows its label.
	PropApplicationKey    = "secmon:application-key"
	PropApplicationLabel  = "secmon:application-label"
	PropDiscovered        = "secmon:discovered"
	PropApplicationOrigin = "secmon:application-origin"
	PropApplicationOwner  = "secmon:application-owner"
	// Cores and extensions of a CMS (WordPress, Shopware) and the facts of Composer packages the
	// platform tells them by.
	PropCMS                 = "secmon:cms"
	PropCMSRole             = "secmon:cms-role"
	PropExtensionKind       = "secmon:extension-kind"
	PropExtensionKey        = "secmon:extension-key"
	PropExtensionPlace      = "secmon:extension-place"
	PropExtensionForm       = "secmon:extension-form"
	PropUpdateURI           = "secmon:update-uri"
	PropExtensionHeader     = "secmon:extension-header"
	PropComposerName        = "secmon:composer-name"
	PropComposerType        = "secmon:composer-type"
	PropInstallerName       = "secmon:installer-name"
	PropShopwarePluginClass = "secmon:shopware-plugin-class"
)

// Status of a target. Only StatusRead means: what the document shows for this
// target is everything there is. With every other status the target was not
// observed (or not completely), and the platform keeps what it knows.
const (
	StatusRead       = "read"
	StatusAbsent     = "absent"
	StatusUnreadable = "unreadable"
	StatusInvalid    = "invalid"
	// StatusUnsupported: the configuration names something the collector does not read
	// (any more): the directories of the entry syft.
	StatusUnsupported = "unsupported"
	StatusTooLarge    = "too_large"
	// StatusTruncated: read, but entries were left out (Skipped says how many).
	StatusTruncated = "truncated"
	// StatusStale: the container list is older than allowed.
	StatusStale = "stale"
	// StatusNotCollected: something is there the collector does not collect
	// without more rights (Docker without a container list).
	StatusNotCollected = "not_collected"
	// StatusPartial: the discovery left places out it was not allowed to look into
	// (home directories of persons with lockfiles); Skipped counts them. For the extensions of
	// a CMS: a place was not looked at, or two content directories are possible.
	StatusPartial = "partial"
)

// Kinds of targets.
const (
	KindOSRelease       = "os_release"
	KindPackageDatabase = "package_database"
	KindLockfile        = "lockfile"
	KindProductRule     = "product_rule"
	KindContainerList   = "container_list"
	// KindDiscovery: the search for applications: read, truncated
	// (a bound was reached, or found applications were sent without their
	// dependencies), stale or invalid.
	KindDiscovery = "discovery"
	// KindCMSExtensions: the extensions of one installation of a CMS in a found application:
	// read, partial, truncated, not_collected (discovery_cms_off), or the status of the file the
	// discovery wrote when it could not be read.
	KindCMSExtensions = "cms_extensions"
	// KindSyft: a directory of the entry syft of the configuration, since 0.5.0 always
	// unsupported.
	KindSyft = "syft"
)

// ContainerSlot holds only the verified enumeration for one placement.
type ContainerSlot struct {
	Name   string   `json:"name,omitempty"`
	Image  string   `json:"image,omitempty"`
	Key    string   `json:"slot_key"`
	Count  int      `json:"count"`
	Images []string `json:"image_keys"`
}
type Unassigned struct {
	ImageKey string `json:"image_key"`
	Image    string `json:"image,omitempty"`
	Count    int    `json:"count"`
	Reason   string `json:"reason"`
}
type PackageSource struct {
	Origin     string `json:"origin"`
	Suite      string `json:"suite"`
	Pocket     string `json:"pocket"`
	Date       string `json:"date"`
	ValidUntil string `json:"valid_until,omitempty"`
}

// Target describes what the collector was asked to read and the outcome.
type Target struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Status    string `json:"status"`
	Ref       string `json:"ref,omitempty"`
	RefPrefix string `json:"ref_prefix,omitempty"`
	// Skipped: entries that were left out (StatusTruncated, StatusStale).
	Skipped int `json:"skipped,omitempty"`
	// OriginIndexes, for the package database: whether the package indexes that
	// prove the origin of packages could be read (read, partial, unavailable).
	OriginIndexes string `json:"origin_indexes,omitempty"`
	// PackageStates, for the package database: "reported" says that every
	// package not installed completely carries secmon:package-state, so one
	// without it is installed (since 0.2.0). Without it nothing is said about
	// the state of a package, as from 0.1.0.
	PackageStates string `json:"package_states,omitempty"`
	// Reasons: why the target is not read completely, as codes (cms_extensions, discovery);
	// never a path.
	Reasons          []string         `json:"reasons,omitempty"`
	Generation       string           `json:"generation,omitempty"`
	Count            *int             `json:"count,omitempty"`
	Slots            *[]ContainerSlot `json:"slots,omitempty"`
	Unassigned       *[]Unassigned    `json:"unassigned,omitempty"`
	Runtime          string           `json:"runtime,omitempty"`
	Candidates       string           `json:"candidates,omitempty"`
	CandidateReasons []string         `json:"candidate_reasons,omitempty"`
	Sources          []PackageSource  `json:"sources,omitempty"`
}

// Options are set by the program, never by the configuration.
type Options struct {
	// SystemRoot is prepended to the fixed list of system paths. Empty on a real host.
	SystemRoot string
	// AdminUID owns the configuration (0 on a real host).
	AdminUID uint32
	Now      func() time.Time
	// FoundHeadsOnly: found applications go out without their dependencies, their
	// lockfiles as truncated (the body would otherwise be too large).
	FoundHeadsOnly bool
	// JSInstance is supplied only by discovery, while the verified directory
	// and local policy are available. The sender only gets projected rows.
	JSInstance func(kind, place string) (string, error)
	VerifiedJS map[string]VerifiedLock
	// VerifiedCMS holds only the CMS evidence already bound to this service.
	VerifiedCMS map[string]VerifiedSite
}

type VerifiedSite struct {
	Targets    []Target
	Components []bom.Component
}

// VerifiedLock belongs to one configured service and one format.
type VerifiedLock struct {
	Target     Target
	Components []bom.Component
	Direct     []string
	Known      bool
}

// AllowPaths puts every path the detection may open on the guard: the fixed
// list and what the configuration names. Nothing else can be opened afterwards.
func AllowPaths(guard *fsaccess.Guard, cfg *config.Config, options Options) {
	AllowSystemPaths(guard, options.SystemRoot)
	AllowHostStatePaths(guard, options.SystemRoot)
	for _, app := range cfg.Applications {
		// Only discovery has the stable salt required to project configured packages.
		if cfg.NoNames && !app.Discovered {
			continue
		}
		if !cfg.CheckApplication(app) {
			continue
		}
		for kind, path := range app.Lockfiles() {
			if _, ok := options.VerifiedJS["lockfile:"+app.Service+":"+kind]; ok {
				continue
			}
			guard.AllowDetection(path)
		}
	}
	for _, rule := range cfg.ProductRules {
		guard.AllowDetection(rule.File)
	}
	if cfg.ContainerList != "" && cfg.Enabled("containers") {
		guard.AllowDetection(cfg.ContainerList)
	}
	for _, app := range cfg.Applications {
		// Only discovery has the stable salt required to project configured packages.
		if cfg.NoNames && !app.Discovered {
			continue
		}
		if app.CMSFile != "" && cfg.Enabled("cms") {
			guard.AllowDetection(app.CMSFile)
		}
	}
}

func appRef(service string) string { return "app:" + service }

// Collect builds the document and the list of targets. It does not fail for a
// target it cannot read: the target says so, and the rest is still reported.
func Collect(ctx context.Context, cfg *config.Config, files fsaccess.FS, options Options) (*bom.Document, []Target) {
	document := bom.New()
	var targets []Target
	now := time.Now
	if options.Now != nil {
		now = options.Now
	}

	release, osStatus := readOSRelease(files, options.SystemRoot)
	targets = append(targets, Target{ID: "os-release", Kind: KindOSRelease, Status: osStatus, Ref: "os"})
	packages := Target{ID: "packages", Kind: KindPackageDatabase, RefPrefix: "pkg:deb/"}
	installed, dpkgStatus, skipped := readDpkgStatus(files, options.SystemRoot)
	packages.Status, packages.Skipped = dpkgStatus, skipped
	if release != nil {
		document.Components = append(document.Components, osComponent(release))
		if dpkgStatus == StatusRead || dpkgStatus == StatusTruncated {
			origins, indexes := readAptOrigins(files, options.SystemRoot, release.ID, release.Codename, installed)
			packages.OriginIndexes = indexes
			packages.PackageStates = "reported"
			components, dropped := debComponents(release, installed, origins)
			document.Components = append(document.Components, components...)
			if dropped > 0 {
				packages.Status, packages.Skipped = StatusTruncated, packages.Skipped+dropped
			}
		}
	} else if dpkgStatus == StatusRead || dpkgStatus == StatusTruncated {
		// Without the distribution the packages cannot be named: they are not reported.
		packages.Status, packages.Skipped = StatusUnreadable, 0
	}
	targets = append(targets, packages)

	for _, rule := range cfg.ProductRules {
		component, status := productComponent(files, rule)
		document.Components = append(document.Components, component)
		targets = append(targets, Target{ID: "rule:" + rule.Name, Kind: KindProductRule, Status: status, Ref: component.BOMRef})
	}

	if cfg.ContainerList != "" && !cfg.Enabled("containers") {
		targets = append(targets, Target{ID: "containers", Kind: KindContainerList, Status: StatusNotCollected})
	} else if cfg.ContainerList != "" {
		maxAge := time.Duration(cfg.ContainerListMaxAgeHours) * time.Hour
		components, status, skipped := containerComponents(files, cfg.ContainerList, cfg.ContainersKeepRegistry, now(), maxAge)
		document.Components = append(document.Components, components...)
		targets = append(targets, Target{ID: "containers", Kind: KindContainerList, Status: status, RefPrefix: "container:", Skipped: skipped})
	}

	for _, app := range cfg.Applications {
		// Only discovery has the stable salt required to project configured packages.
		if cfg.NoNames && !app.Discovered {
			continue
		}
		if !cfg.CheckApplication(app) {
			for _, kind := range app.Kind {
				targets = append(targets, Target{ID: "lockfile:" + app.Service + ":" + kind, Kind: KindLockfile, Status: StatusNotCollected})
			}
			continue
		}
		component, direct, lockTargets, lockfile := applicationWithOptions(files, app, options)
		targets = append(targets, lockTargets...)
		targets = append(targets, cmsComponents(files, app, &component, lockfile, options.FoundHeadsOnly, !cfg.Enabled("cms"))...)
		if !app.Discovered && !cfg.NoNames && cfg.Enabled("cms") {
			site := options.VerifiedCMS[app.Service]
			component.Components = append(component.Components, site.Components...)
			targets = append(targets, site.Targets...)
		}
		if direct != nil {
			sort.Strings(direct)
			document.Dependencies = append(document.Dependencies, bom.Dependency{Ref: component.BOMRef, DependsOn: direct})
		}
		document.Components = append(document.Components, component)
	}

	if cfg.Syft != nil {
		targets = append(targets, syftTargets(cfg.Syft)...)
	}

	bom.SortComponents(document.Components)
	sort.Slice(document.Dependencies, func(i, j int) bool { return document.Dependencies[i].Ref < document.Dependencies[j].Ref })
	sort.Slice(targets, func(i, j int) bool { return targets[i].ID < targets[j].ID })
	return document, targets
}

// applicationComponent reads the lockfiles of one application. direct is nil
// if no lockfile tells direct from transitive dependencies.
func applicationComponent(files fsaccess.FS, app config.Application, foundHeadsOnly bool) (component bom.Component, direct []string, targets []Target, composer lockResult) {
	return applicationWithOptions(files, app, Options{FoundHeadsOnly: foundHeadsOnly})
}

func applicationWithOptions(files fsaccess.FS, app config.Application, options Options) (component bom.Component, direct []string, targets []Target, composer lockResult) {
	component = bom.Component{
		Type: "application", BOMRef: appRef(app.Service), Name: app.Service,
		Properties: []bom.Property{
			{Name: PropSystem, Value: app.System},
			{Name: PropEnvironment, Value: app.Environment},
		},
	}
	if app.Discovered {
		// No system and no environment: the platform knows them from its assignment.
		// A suppressed label stays empty, including for a legacy application.
		component.Name = app.Label
		component.Properties = []bom.Property{
			{Name: PropApplicationKey, Value: app.Key},
			{Name: PropApplicationLabel, Value: app.Label},
			{Name: PropDiscovered, Value: "true"},
		}
		if app.Origin != "" {
			component.Properties = append(component.Properties, bom.Property{Name: PropApplicationOrigin, Value: app.Origin})
		}
		if app.Owner != "" {
			component.Properties = append(component.Properties, bom.Property{Name: PropApplicationOwner, Value: app.Owner})
		}
	}
	known := map[string]bool{}
	kinds := append([]string(nil), app.Kind...)
	sort.Strings(kinds)
	var directKnown []string
	for _, kind := range kinds {
		prefix := component.BOMRef + "/" + kind + "/"
		if app.Discovered && options.FoundHeadsOnly {
			// Nothing of it is read: the platform keeps what it knew of it.
			targets = append(targets, Target{
				ID: "lockfile:" + app.Service + ":" + kind, Kind: KindLockfile, Status: StatusTruncated, RefPrefix: prefix,
			})
			continue
		}
		js := kind == "npm" || kind == "pnpm"
		if lock, ok := options.VerifiedJS["lockfile:"+app.Service+":"+kind]; js && ok {
			targets = append(targets, lock.Target)
			component.Components = append(component.Components, lock.Components...)
			if lock.Known {
				directKnown = append(directKnown, kind)
				if direct == nil {
					direct = []string{}
				}
				direct = append(direct, lock.Direct...)
			}
			continue
		}
		separate := js && (options.JSInstance != nil || options.VerifiedJS != nil)
		result := readLockfile(files, kind, app.Lockfiles()[kind], separate)
		if separate && (result.Status == lockRead || result.Status == StatusPartial) {
			result = keyInstallations(result, kind, options.JSInstance)
		}
		if kind == "composer" {
			composer = result
		}
		target := Target{
			ID: "lockfile:" + app.Service + ":" + kind, Kind: KindLockfile, Status: result.Status, RefPrefix: prefix,
		}
		if result.Skipped > 0 {
			target.Skipped = result.Skipped
			target.Reasons = []string{"identity_unknown"}
		}
		targets = append(targets, target)
		if result.DirectKnown {
			directKnown = append(directKnown, kind)
			if direct == nil {
				direct = []string{}
			}
		}
		for _, dep := range result.Dependencies {
			identity := dep.Purl
			if identity == "" {
				identity = dep.Name + "@" + dep.Version
			}
			if !separate && known[identity] {
				continue
			}
			known[identity] = true
			child := bom.Component{
				Type: "library", BOMRef: prefix + dep.Name + "@" + dep.Version,
				Name: dep.Name, Version: dep.Version, Purl: dep.Purl,
			}
			if dep.Unresolved {
				// Not a release: the version stays out of the field that is compared.
				child.Version = ""
				if dep.Version != "" {
					child.Properties = append(child.Properties, bom.Property{Name: PropUnresolvedVersion, Value: dep.Version})
				}
			}
			if dep.InstanceKey != "" {
				child.Properties = append(child.Properties, bom.Property{Name: PropInstanceKey, Value: dep.InstanceKey})
				if dep.Duplicate {
					child.BOMRef += "/" + dep.InstanceKey
				}
			}
			for _, fact := range [][2]string{{PropComposerType, dep.ComposerType}, {PropInstallerName, dep.InstallerName}, {PropShopwarePluginClass, dep.PluginClass}} {
				if fact[1] != "" {
					child.Properties = append(child.Properties, bom.Property{Name: fact[0], Value: fact[1]})
				}
			}
			switch dep.Scope {
			case "development":
				// "excluded" is how CycloneDX marks use outside of runtime; the
				// property is the one the generator of the ecosystem writes.
				child.Scope = "excluded"
				marker := "cdx:npm:package:development"
				if kind == "composer" {
					marker = "cdx:composer:package:isDevRequirement"
				}
				child.Properties = append(child.Properties, bom.Property{Name: marker, Value: "true"})
			case "unknown":
				child.Properties = append(child.Properties, bom.Property{Name: PropDependencyScope, Value: "unknown"})
			}
			if dep.Direct {
				direct = append(direct, child.BOMRef)
			}
			component.Components = append(component.Components, child)
		}
	}
	if len(directKnown) > 0 {
		component.Properties = append(component.Properties, bom.Property{Name: PropDirectKnown, Value: strings.Join(directKnown, ",")})
	}
	return component, direct, targets, composer
}
