// Package detect reads the software state of a host from the files the
// configuration names and from a short fixed list. It searches nothing.
package detect

import (
	"context"
	"sort"
	"strconv"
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
	PropDetectedBy     = "secmon:detected-by"
	// An application the command discover found has no system; the platform
	// assigns it by its key, stable on the host, and shows its label.
	PropApplicationKey    = "secmon:application-key"
	PropApplicationLabel  = "secmon:application-label"
	PropDiscovered        = "secmon:discovered"
	PropApplicationOrigin = "secmon:application-origin"
	PropApplicationOwner  = "secmon:application-owner"
)

// Status of a target. Only StatusRead means: what the document shows for this
// target is everything there is. With every other status the target was not
// observed (or not completely), and the platform keeps what it knows.
const (
	StatusRead        = "read"
	StatusAbsent      = "absent"
	StatusUnreadable  = "unreadable"
	StatusInvalid     = "invalid"
	StatusUnsupported = "unsupported"
	StatusTooLarge    = "too_large"
	// StatusTruncated: read, but entries were left out (Skipped says how many).
	StatusTruncated = "truncated"
	// StatusStale: the container list is older than allowed.
	StatusStale = "stale"
	// StatusFailed and StatusChecksumMismatch belong to the separate syft program.
	StatusFailed = "failed"
	// StatusNotCollected: something is there the collector does not collect
	// without more rights (Docker without a container list).
	StatusNotCollected = "not_collected"
	// StatusPartial: the discovery left places out it was not allowed to look into
	// (home directories of persons with lockfiles); Skipped counts them.
	StatusPartial          = "partial"
	StatusChecksumMismatch = "checksum_mismatch"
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
	KindSyft      = "syft"
)

// Target is one thing the collector was told to read, with what became of it.
// The components of a target are the one with the reference Ref, or all whose
// reference starts with RefPrefix.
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
}

// Options are set by the program, never by the configuration.
type Options struct {
	// SystemRoot is prepended to the fixed list of system paths. Empty on a real host.
	SystemRoot string
	// AdminUID owns the configuration and the syft program (0 on a real host).
	AdminUID uint32
	Syft     SyftRunner
	Now      func() time.Time
	// FoundHeadsOnly: found applications go out without their dependencies, their
	// lockfiles as truncated (the body would otherwise be too large).
	FoundHeadsOnly bool
}

// AllowPaths puts every path the detection may open on the guard: the fixed
// list and what the configuration names. Nothing else can be opened afterwards.
func AllowPaths(guard *fsaccess.Guard, cfg *config.Config, options Options) {
	AllowSystemPaths(guard, options.SystemRoot)
	AllowHostStatePaths(guard, options.SystemRoot)
	for _, app := range cfg.Applications {
		for _, path := range app.Lockfiles() {
			guard.AllowDetection(path)
		}
	}
	for _, rule := range cfg.ProductRules {
		guard.AllowDetection(rule.File)
	}
	if cfg.ContainerList != "" {
		guard.AllowDetection(cfg.ContainerList)
	}
	if cfg.Syft != nil {
		guard.AllowCore(cfg.Syft.Path)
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
			document.Components = append(document.Components, debComponents(release, installed, origins)...)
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

	if cfg.ContainerList != "" {
		maxAge := time.Duration(cfg.ContainerListMaxAgeHours) * time.Hour
		components, status, skipped := containerComponents(files, cfg.ContainerList, cfg.ContainersKeepRegistry, now(), maxAge)
		document.Components = append(document.Components, components...)
		targets = append(targets, Target{ID: "containers", Kind: KindContainerList, Status: status, RefPrefix: "container:", Skipped: skipped})
	}

	applications := map[string]*bom.Component{}
	knownByApp := map[string]map[string]bool{}
	for _, app := range cfg.Applications {
		component, direct, known, lockTargets := applicationComponent(files, app, options.FoundHeadsOnly)
		knownByApp[app.Service] = known
		targets = append(targets, lockTargets...)
		if direct != nil {
			sort.Strings(direct)
			document.Dependencies = append(document.Dependencies, bom.Dependency{Ref: component.BOMRef, DependsOn: direct})
		}
		applications[app.Service] = &component
	}

	if cfg.Syft != nil {
		targets = append(targets, runSyft(ctx, cfg.Syft, files, options, document, applications, knownByApp)...)
	}
	for _, app := range cfg.Applications {
		document.Components = append(document.Components, *applications[app.Service])
	}

	bom.SortComponents(document.Components)
	sort.Slice(document.Dependencies, func(i, j int) bool { return document.Dependencies[i].Ref < document.Dependencies[j].Ref })
	sort.Slice(targets, func(i, j int) bool { return targets[i].ID < targets[j].ID })
	return document, targets
}

// applicationComponent reads the lockfiles of one application. direct is nil
// if no lockfile tells direct from transitive dependencies.
func applicationComponent(files fsaccess.FS, app config.Application, foundHeadsOnly bool) (component bom.Component, direct []string, known map[string]bool, targets []Target) {
	component = bom.Component{
		Type: "application", BOMRef: appRef(app.Service), Name: app.Service,
		Properties: []bom.Property{
			{Name: PropSystem, Value: app.System},
			{Name: PropEnvironment, Value: app.Environment},
		},
	}
	if app.Discovered {
		// No system and no environment: the platform knows them from its assignment.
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
	known = map[string]bool{}
	kinds := append([]string(nil), app.Kind...)
	sort.Strings(kinds)
	var directKnown []string
	for _, kind := range kinds {
		prefix := component.BOMRef + "/" + kind + "/"
		if app.Discovered && foundHeadsOnly {
			// Nothing of it is read: the platform keeps what it knew of it.
			targets = append(targets, Target{
				ID: "lockfile:" + app.Service + ":" + kind, Kind: KindLockfile, Status: StatusTruncated, RefPrefix: prefix,
			})
			continue
		}
		result := readLockfile(files, kind, app.Lockfiles()[kind])
		targets = append(targets, Target{
			ID: "lockfile:" + app.Service + ":" + kind, Kind: KindLockfile, Status: result.Status, RefPrefix: prefix,
		})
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
			if known[identity] {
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
	return component, direct, known, targets
}

// runSyft runs the separate program once per configured directory. Before
// every run the program is opened and checked anew, and the checked file
// itself is executed. Every directory is its own target with its own status.
func runSyft(ctx context.Context, syft *config.Syft, files fsaccess.FS, options Options, document *bom.Document,
	applications map[string]*bom.Component, knownByApp map[string]map[string]bool) []Target {
	hostKnown := map[string]bool{}
	for _, component := range document.Components {
		if component.Purl != "" {
			hostKnown[component.Purl] = true
		}
	}
	var targets []Target
	for index, scan := range syft.Targets {
		parentRef, known := "", hostKnown
		if scan.Service != "" {
			parentRef, known = appRef(scan.Service), knownByApp[scan.Service]
		}
		target := Target{ID: "syft:" + strconv.Itoa(index), Kind: KindSyft, RefPrefix: syftRefPrefix(parentRef, index)}
		target.Status, target.Skipped = func() (string, int) {
			if options.Syft == nil {
				return StatusFailed, 0
			}
			// Without the stated checksum the program does not run.
			program, ok := OpenSyft(files, syft, options.AdminUID)
			if !ok {
				return StatusChecksumMismatch, 0
			}
			defer program.Close()
			output, err := options.Syft(ctx, program, SyftArgs(scan.Path))
			if err != nil {
				return StatusFailed, 0
			}
			components, dropped, ok := syftComponents(output, target.RefPrefix, known)
			if !ok {
				return StatusFailed, 0
			}
			if scan.Service != "" {
				app := applications[scan.Service]
				app.Components = append(app.Components, components...)
			} else {
				document.Components = append(document.Components, components...)
			}
			if dropped > 0 {
				return StatusTruncated, dropped
			}
			return StatusRead, 0
		}()
		targets = append(targets, target)
	}
	return targets
}
