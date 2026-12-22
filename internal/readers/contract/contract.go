// Package contract is the only interface between the registry and a family.
// A family never receives a root, a configuration, a raw file or a clock.
package contract

import (
	"errors"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

var (
	ErrNotExist   = fs.ErrNotExist
	ErrMasked     = fsaccess.ErrMasked
	ErrDenied     = fsaccess.ErrDenied
	ErrUnreadable = fsaccess.ErrUnreadable
	ErrTooLarge   = fsaccess.ErrTooLarge
	ErrBudget     = errors.New("budget exhausted")
)

type File interface {
	io.Reader
	io.ReaderAt
	Info() fsaccess.Info
	Resolved() string
}

type Limits struct {
	Read, Memory int64
	Checksum     bool
}

// ReadAll can only allocate against the reservation on this open handle.
func ReadAll(file File, max int64) ([]byte, error) {
	if f, ok := file.(interface{ ReadAll(int64) ([]byte, error) }); ok {
		return f.ReadAll(max)
	}
	return nil, ErrBudget
}

type Application struct {
	Key, Dir string
	// Separate host scopes at a configured directory. True permits only CMS,
	// false excludes CMS. Nil keeps the ordinary combined reader selection.
	CMSOnly    *bool    `json:"-"`
	Discovered bool     `json:"-"`
	Covered    []string `json:"-"` // Relative lockfile names already handled by detect.
}
type Program struct {
	Key, Path, Resolved string
	Device, Inode       uint64
}

// WithFile owns the handle. Use it only within the callback. A failed
// verification on close invalidates the entire result, even if ignored.
type View interface {
	ReadProc(pid int, name string, limit int64) ([]byte, error)
	Stat(string) (fsaccess.Info, error)
	ReadDir(string) ([]string, error)
	WithFile(path string, limits Limits, read func(File) error) error
}

// Reserve before allocating scratch space. Release it when done. A false
// result ends this reader. Check Active in loops that do no I/O.
type Meter interface {
	Active() bool
	Reserve(bytes int64) bool
	Release(bytes int64)
}

type ChecksumMeter interface {
	Meter
	ChecksumRemaining() int64
}

// ChecksumRemaining reports no capacity when the caller supplied only
// the basic meter, for example when running a parser in isolation.
func ChecksumRemaining(m Meter) int64 {
	if cm, ok := m.(ChecksumMeter); ok {
		return cm.ChecksumRemaining()
	}
	return 0
}

type Input struct {
	Now    time.Time
	Files  View
	Budget Meter
	Names  *identity.Policy
	Slot   identity.SlotKey
	// Verified logical locations only. Never copy into output.
	Application    string
	ApplicationKey string
	Covered        []string `json:"-"`
	CMSComposer    bool     `json:"-"` // May consult composer.lock for this CMS at this place.
	Homes          []string
	Programs       []Program
	NetworkPIDs    []int
}

type Component = bom.Component
type Property = bom.Property
type Hash = bom.Hash

// Ownership is local evidence only, scoped by the result's slot.
type Ownership struct {
	Device, Inode uint64
	Instance      identity.InstanceKey
}

type Source struct {
	Origin, Suite, Pocket string
	Date, ValidUntil      time.Time
}

// Paths are local evidence only. They are never part of a generation.
type UnprovenComponent struct {
	Component     Component
	Paths         []string `json:"-"` // requested first, File.Resolved() last
	Device, Inode uint64
}

var privateRelease = regexp.MustCompile(`(?i)^[0-9]+(\.[0-9]+)*([.-]?(alpha|beta|rc|pre|preview|dev|canary|next|patch|p)[.-]?[0-9]+)?$`)

// ValidPrivateVersion checks the whole release for disclosure in no_names
// mode. Stripping a local identifier could falsely imply a different release.
func ValidPrivateVersion(version string) bool {
	return len(version) <= 64 && privateRelease.MatchString(version)
}

// ApplicationPackage projects validated lockfile coordinates only. The
// caller has already bound the opaque package and installation in BOMRef.
func (in Input) ApplicationPackage(c Component, kind, name, version string, proven, unresolved bool) Component {
	if in.Names.NoNames() {
		if !ValidPrivateVersion(version) {
			version, unresolved = "", false
		}
		if !proven {
			c.Name, c.Version, c.Purl = "private", version, ""
			return c
		}
	}
	c.Name, c.Version = name, version
	if unresolved {
		c.Properties = append(c.Properties, Property{Name: "secmon:unresolved-version", Value: version})
		c.Version = ""
	}
	if kind == "npm" {
		c.Purl = bom.NpmPurl(name, c.Version)
	} else {
		namespace, leaf := "", name
		if kind == "composer" {
			namespace, leaf, _ = strings.Cut(name, "/")
		}
		c.Purl = bom.Purl(kind, namespace, leaf, c.Version, nil)
	}
	c.Purl = strings.ReplaceAll(c.Purl, "+", "%2B")
	return c
}

// InstallPlace classifies only the verified logical destination.
func (in Input) InstallPlace(resolved string) string {
	if in.Slot != identity.Host {
		return "container"
	}
	for _, home := range in.Homes {
		if home != "" && strings.HasPrefix(resolved, home+"/") {
			return "person"
		}
	}
	switch {
	case strings.HasPrefix(resolved, "/usr/local/"):
		return "local"
	case strings.HasPrefix(resolved, "/opt/"):
		return "opt"
	case strings.HasPrefix(resolved, "/tmp/"), strings.HasPrefix(resolved, "/var/tmp/"):
		return "tmp"
	}
	return "system"
}

// ToolResult belongs to one fixed tool reader path. A nil ToolResults map
// leaves the whole attempt authoritative (e.g. on cancellation).
type ToolResult struct {
	Status  string
	Skipped int
}

// JavaTrees is local evidence for one complete host traversal. All addresses
// in an outer file share one verdict, including children visited before a gap.
// Only the outer address carries the count. Nil keeps the whole run together.
type JavaTrees map[identity.InstanceKey]*JavaTree

type JavaTree struct {
	Root    identity.InstanceKey
	Skipped int
	Reason  string
}

type Result struct {
	PrimaryRead      bool `json:"-"` // Only honoured by Registry.Bind.
	Status           string
	Reason           string
	Skipped          int
	Candidates       string
	CandidateReasons []string
	Sources          []Source
	Components       []Component
	Owners           []Ownership           `json:"-"`
	Unproven         []UnprovenComponent   `json:"-"`
	ToolResults      map[string]ToolResult `json:"-"`
	JavaTrees        JavaTrees             `json:"-"`
}

type Reader func(Input) Result

// Group is the collect switch. Files and Dirs are separate, anchored
// path.Match patterns. @app, @home and @program are supplied by the caller,
// never interpreted as globs. A nil Read is an unimplemented slot.
type Spec struct {
	Family, Group, Kind, Target string
	Files, Dirs                 []string
	SideFiles, SideDirs         []string
	Read                        Reader
	Owned                       func(Input, []string) ([]string, error)
	// Find and Finalize are exclusive to the programs adapter.
	Find      func(Input) ([]Program, Result)
	Finalize  func(Input, []UnprovenComponent) Result
	Lockfiles []LockfilePattern
}

type LockfilePattern struct {
	Family, Kind, Pattern string
}

// ApplicationSlot derives the root permissions from the same patterns the
// application finder consumes. Patterns are relative to the application.
func ApplicationSlot(s Spec) Spec {
	for i := range s.Lockfiles {
		s.Lockfiles[i].Family = s.Family
		s.Files = append(s.Files, "@app/"+s.Lockfiles[i].Pattern)
	}
	return s
}
