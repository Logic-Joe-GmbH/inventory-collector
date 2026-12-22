// Package readers binds each built-in family to the same selection, naming
// policy and search budget. Discovery calls Run sequentially, once per root.
package readers

import (
	"bytes"
	"context"
	"errors"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type Application = contract.Application
type Program = contract.Program

// Place is supplied by discovery, never by a reader or by a manifest.
// Prove must verify OS or package evidence through the metered proof view.
// All callbacks must be safe for concurrent use after a timeout.
type Place struct {
	Slot         identity.SlotKey
	PID          int
	CheckProcess func(context.Context) error
	Prove        func(contract.View) (bool, error)
	Volume       func(logical, host string) bool
	LocalOverlay func(host fsaccess.Mount) bool
	Applications []Application
	Programs     []Program
	application  Application
	Homes        []string
	NetworkPIDs  []int
}

// Target deliberately has no place for candidate paths or Unproven.
type Target struct {
	Family, Kind, ID string
	Slot             identity.SlotKey
	AccessReason     string `json:"-"`
	SideFailures     int    `json:"-"`
	LinksOutside     int    `json:"-"`
	Status           string
	Reason           string
	Skipped          int
	Candidates       string
	CandidateReasons []string
	Sources          []contract.Source
	Components       []contract.Component
	Owners           []contract.Ownership           `json:"-"`
	ToolResults      map[string]contract.ToolResult `json:"-"`
	JavaTrees        contract.JavaTrees             `json:"-"`
}

type collected struct {
	Target
	pending []contract.UnprovenComponent
}

func (t *collected) accept(a attempt) {
	t.AccessReason, t.SideFailures = a.reason, a.sideFailures
	t.LinksOutside = a.linksOutside
	t.Status, t.Reason, t.Skipped = a.Status, a.Reason, a.Skipped
	t.Candidates, t.CandidateReasons, t.Sources = a.Candidates, a.CandidateReasons, a.Sources
	t.Components, t.Owners, t.pending = a.Components, a.Owners, a.Unproven
	t.ToolResults = a.ToolResults
	t.JavaTrees = a.JavaTrees
}

type Registry struct {
	accessHung atomic.Bool
	pids       func() ([]int, error)
	known      atomic.Pointer[[]int]

	configuredApps bool

	blocked map[string]bool
	cfg     config.Config
	names   *identity.Policy
	budget  *Budget
	slots   []contract.Spec
	timeout time.Duration
	open    func(Place, *view) (root, error)
}

func New(cfg *config.Config, names *identity.Policy, budget *Budget) (*Registry, error) {
	if cfg == nil || names == nil || budget == nil || budget.deadline.IsZero() {
		return nil, errors.New("incomplete reader configuration")
	}
	return &Registry{
		configuredApps: cfg.HasConfiguredApplications(),

		blocked: make(map[string]bool),
		pids:    processIDs,
		cfg:     config.Config{Collect: slices.Clone(cfg.Collect), DiscoveryOff: cfg.DiscoveryOff, DiscoveryCMSOff: cfg.DiscoveryCMSOff},
		names:   names, budget: budget, slots: Slots(), timeout: 30 * time.Second, open: openRoot,
	}, nil
}

// Adapters are the fixed entry points owned outside internal/readers.
// Discovery binds these callbacks when assembling the registry, before the first Run.
type Adapters struct {
	Containers, Processes, Resources, Ports contract.Reader
	WordPress, Shopware                     contract.Reader
}

func (r *Registry) Bind(a Adapters) error {
	if a.Containers == nil || a.Processes == nil || a.Resources == nil || a.Ports == nil || a.WordPress == nil || a.Shopware == nil {
		return errors.New("incomplete reader adapters")
	}
	for i := range r.slots {
		spec := &r.slots[i]
		switch spec.Family {
		case "containers":
			spec.Read = a.Containers
		case "processes":
			spec.Read = a.Processes
		case "resources":
			spec.Read = a.Resources
		case "ports":
			spec.Read = a.Ports
		case "wordpress":
			spec.Read = a.WordPress
		case "shopware":
			spec.Read = a.Shopware
		default:
			continue
		}
		adapter := spec.Read
		spec.Read = func(in contract.Input) contract.Result {
			result := adapter(in)
			if result.PrimaryRead {
				in.Files.(*view).primary = true
			}
			return result
		}
	}
	return nil
}

// Hung tells the discovery supervisor to retire this process after Run.
func (r *Registry) Hung() bool { return r.accessHung.Load() || len(r.blocked) != 0 }

func processIDs() ([]int, error) {
	return (fsaccess.Policy{}).PIDs()
}

type hostView struct {
	*view
	pids  func() ([]int, error)
	known *atomic.Pointer[[]int]
}

func (h hostView) ReadProc(pid int, name string, limit int64) ([]byte, error) {
	if !h.lease.Active() {
		return nil, contract.ErrBudget
	}
	ceilings := map[string]int64{"stat": 8192, "status": 65536, "cgroup": 65536, "mountinfo": 4 << 20}
	if pid <= 0 || limit <= 0 || limit > ceilings[name] {
		return nil, contract.ErrDenied
	}
	if err := h.checkPID(pid); err != nil {
		return nil, err
	}
	return h.view.ReadProc(pid, name, limit)
}

// ScanPIDs refreshes the admission list once per enumeration, including
// the final comparison. Lookup reuses it and still checks live stat/cgroup.
func (h hostView) ScanPIDs() ([]int, error) {
	if !h.lease.Active() {
		return nil, contract.ErrBudget
	}
	ids, err := h.pids()
	if err != nil {
		return nil, err
	}
	if !h.lease.Active() {
		return nil, contract.ErrBudget
	}
	h.known.Store(&ids)
	return slices.Clone(ids), nil
}

func (h hostView) checkPID(pid int) error {
	ids := h.known.Load()
	if ids == nil {
		if _, err := h.ScanPIDs(); err != nil {
			return err
		}
		ids = h.known.Load()
	}
	if _, found := slices.BinarySearch(*ids, pid); !found {
		return contract.ErrNotExist
	}
	return nil
}

// ReadMountRoot is only available to discovery through WithHost.
func (h hostView) ReadMountRoot(pid int) ([]byte, error) {
	if !h.lease.Active() {
		return nil, contract.ErrBudget
	}
	if pid <= 0 || h.reason != "" || h.spec.Family != "containers" {
		return nil, contract.ErrDenied
	}
	if err := h.checkPID(pid); err != nil {
		return nil, err
	}
	var line []byte
	data, err := h.buffer(fsaccess.MountRootLimit, func() ([]byte, error) {
		b, root, err := (fsaccess.Policy{}).MountPrefix(pid)
		line = root
		return b, h.record(err)
	})
	if err != nil {
		return nil, err
	}
	h.lease.Release(int64(len(data) - len(line)))
	// A chroot can have no "/" entry. Keep this distinct from an I/O
	// failure and from exhausting the projection bound.
	if len(line) == 0 && len(data) == fsaccess.MountRootLimit {
		return nil, contract.ErrTooLarge
	}
	return bytes.Clone(line), nil
}

// Only the container search callback gets this view, never the reader or its proof.
type placeView struct{ *view }

func (p placeView) ContainerPasswd() ([]byte, error) {
	source, ok := p.fs.(interface{ ContainerPasswd() ([]byte, error) })
	if !ok || p.reason != "" {
		return nil, contract.ErrDenied
	}
	return p.buffer(1<<20, source.ContainerPasswd)
}

// WithHost lends container discovery a fresh view for enumeration and live
// checks. It may be called concurrently, including from CheckProcess.
func (r *Registry) WithHost(ctx context.Context, f func(contract.Input) error) error {
	return r.withAccess(ctx, Place{Slot: identity.Host}, f)
}

// WithPlace is only for a verified container. It never grants access
// to application trees or the host's account files.
func (r *Registry) WithPlace(ctx context.Context, p Place, f func(contract.Input) error) error {
	if !r.cfg.Enabled("containers") || p.Slot == identity.Host || p.PID <= 0 {
		return contract.ErrDenied
	}
	if _, err := r.names.Instance("container", p.Slot, "/"); err != nil {
		return fsaccess.ErrWrongRoot
	}
	return r.withAccess(ctx, p, f)
}

func (r *Registry) withAccess(parent context.Context, p Place, f func(contract.Input) error) error {
	if f == nil {
		return contract.ErrDenied
	}
	if r.accessHung.Load() || !r.budget.Active() || parent.Err() != nil {
		return contract.ErrBudget
	}
	ctx, cancel := context.WithTimeout(parent, min(r.timeout, time.Until(r.budget.deadline)))
	defer cancel()
	l := &lease{budget: r.budget, ctx: ctx}
	done := make(chan error, 1)
	go func() {
		err := contract.ErrUnreadable
		defer func() {
			if recover() != nil {
				err = contract.ErrUnreadable
			}
			l.finish(false)
			done <- err
		}()
		err = r.access(p, l, f)
	}()
	select {
	case <-ctx.Done():
		r.accessHung.Store(true)
		l.finish(true)
		return contract.ErrBudget
	case err := <-done:
		if !l.Active() {
			return contract.ErrBudget
		}
		return err
	}
}

func (r *Registry) access(p Place, l *lease, f func(contract.Input) error) (err error) {
	spec := contract.Spec{Files: []string{"/etc/os-release", "/usr/lib/os-release"}}
	if p.Slot == identity.Host {
		spec.Family = "containers"
		if r.cfg.Enabled("containers") {
			const dir = "/var/lib/inventory-collector-containers"
			spec.Files = append(spec.Files, dir, dir+"/containers.v2.json")
		}
	}
	v := &view{lease: l, spec: spec, place: p}
	if !l.Active() {
		return contract.ErrBudget
	}
	root, err := r.open(p, v)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			err = closeErr
		} else if v.closeErr != nil {
			err = v.closeErr
		}
	}()
	v.fs = root
	if !l.Active() {
		return contract.ErrBudget
	}
	in := contract.Input{Now: r.budget.Usage().Started.UTC(), Names: r.names, Budget: l, Slot: p.Slot}
	if p.Slot == identity.Host {
		in.Files = hostView{view: v, pids: r.pids, known: &r.known}
	} else {
		in.Files = placeView{v}
	}
	return f(in)
}

func (v *view) checkProcess() error {
	if !v.lease.Active() {
		return contract.ErrBudget
	}
	return v.place.CheckProcess(v.lease.ctx)
}

func openRoot(place Place, v *view) (root, error) {
	policy := fsaccess.Policy{
		Allow: v.allow, Volume: place.Volume, LocalOverlay: place.LocalOverlay,
		Listed: func(p string) bool { return v.derived == p },
	}
	if place.Slot == identity.Host {
		return fsaccess.NewHost(policy)
	}
	if place.Prove == nil || place.CheckProcess == nil {
		return nil, fsaccess.ErrWrongRoot
	}
	policy.CheckProcess = v.checkProcess
	return fsaccess.NewContainer(place.PID, policy, func(files fsaccess.FS) (bool, error) {
		// During the proof the reader is not running. Its own policy must
		// not retain access to os-release or package databases afterwards.
		family := v.spec
		defer func() {
			v.spec, v.primary, v.listed = family, false, nil
		}()
		v.spec = contract.Spec{Files: []string{
			"/etc/os-release", "/usr/lib/os-release", "/var/lib/dpkg/status",
			"/lib/apk/db/installed", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages",
			"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/Packages",
		}}
		v.fs = files
		ok, err := place.Prove(v)
		return ok && !v.failed && v.lease.Active(), err
	})
}

func (b *Budget) container() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.active() || b.usage.Containers >= MaxContainers {
		return false
	}
	b.usage.Containers++
	return true
}

func (l *lease) stop() {
	l.budget.mu.Lock()
	defer l.budget.mu.Unlock()
	l.stopped = true
}

func truncated(count int) contract.Result {
	return contract.Result{Status: "truncated", Reason: "budget_exhausted", Skipped: max(count, 1)}
}

func (r *Registry) Run(ctx context.Context, place Place) []Target {
	host := place.Slot == identity.Host
	containers := r.cfg.Enabled("containers")
	if !containers {
		if !host {
			return nil // No breakdown, not even a slot key. The host reports not_collected.
		}
		place.NetworkPIDs = nil
	}
	valid := host && place.PID == 0
	if !host && containers && place.PID > 0 {
		_, err := r.names.Instance("container", place.Slot, "/")
		valid = err == nil
	}
	counted, exhausted := false, false
	var results []collected
	var search attempt
	if valid && (r.cfg.Enabled("programs") || r.cfg.Enabled("runtimes")) {
		for _, spec := range r.slots {
			if spec.Family != "programs" || spec.Find == nil {
				continue
			}
			if !host {
				counted, exhausted = true, !r.budget.container()
			}
			place.Programs = nil
			search = attempt{Result: truncated(1)}
			if !exhausted {
				place.Programs, search = r.findPrograms(ctx, place, spec)
			}
			break
		}
	}
	run := func(spec contract.Spec, app *Application, beforeBulk func()) {
		if host && app != nil && app.CMSOnly != nil && *app.CMSOnly != (spec.Group == "cms") {
			return
		}
		p := place
		t := collected{Target: Target{Family: spec.Family, Kind: spec.Kind, ID: spec.Target, Slot: place.Slot}}
		if app != nil {
			p.application = *app
			if app.Key == "" || strings.ContainsAny(app.Key, "/:\x00") || app.Dir == "" {
				t.Status = "invalid"
				results = append(results, t)
				return
			}
			prefix, suffix, _ := strings.Cut(spec.Target, ":")
			t.ID = prefix + ":" + app.Key
			if suffix != "" {
				t.ID += ":" + suffix
			}
		}
		if !host && valid {
			t.ID = "container:" + string(place.Slot) + "/" + t.ID
		}
		enabled := r.cfg.Enabled(spec.Group)
		if spec.Group == "applications" && app != nil {
			enabled = r.cfg.CheckApplication(config.Application{Discovered: app.Discovered})
		}
		switch {
		case !enabled || spec.Read == nil:
			t.Status = "not_collected"
		case !valid:
			t.Status = "invalid"
		default:
			if !host && !counted {
				counted, exhausted = true, !r.budget.container()
			}
			if exhausted || !r.budget.Active() || ctx.Err() != nil {
				t.accept(attempt{Result: truncated(1)})
			} else {
				t.accept(r.runOne(ctx, p, spec, r.timeout, beforeBulk))
			}
		}
		results = append(results, t)
	}
	// The package databases and application lockfiles precede global
	// tools. APT yields once before its many-file status.d fallback.
	locksDone := false
	locks := func() {
		if locksDone {
			return
		}
		locksDone = true
		for _, spec := range r.slots {
			if spec.Group == "applications" {
				for _, app := range place.Applications {
					run(spec, &app, nil)
				}
			}
		}
	}
	for _, spec := range r.slots {
		if spec.Group == "os" || spec.Group == "packages" && spec.Family != "apt" {
			run(spec, nil, nil)
		}
	}
	for _, spec := range r.slots {
		if spec.Family == "apt" {
			run(spec, nil, locks)
		}
	}
	locks()
	for _, app := range place.Applications {
		for _, spec := range r.slots {
			if spec.Group == "cms" {
				run(spec, &app, nil)
			}
		}
	}
	for _, spec := range r.slots {
		if spec.Group == "os" || spec.Group == "packages" || spec.Group == "applications" || spec.Group == "cms" {
			continue
		}
		if !host && (spec.Group == "containers" || spec.Group == "processes" || spec.Group == "resources" || spec.Group == "ports") {
			continue
		}
		run(spec, nil, nil)
		if spec.Family == "java" {
			for _, app := range place.Applications {
				run(spec, &app, nil)
			}
		}
	}
	r.resolveOwnership(ctx, place, results)
	targets := make([]Target, len(results))
	for i := range results {
		t := &results[i]
		if (t.Family == "programs" || t.Family == "gobin") && t.Status != "not_collected" {
			t.mergeGap(search)
		}
		targets[i] = t.Target
	}
	return targets
}

func programPath(p string) bool {
	if !path.IsAbs(p) || p == "/" || path.Clean(p) != p || strings.ContainsAny(p, "$%\x00\n") || fsaccess.DeniedName(p, true) {
		return false
	}
	switch path.Base(p) {
	case "env", "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "csh", "tcsh":
		return false
	}
	return true
}

func (r *Registry) findPrograms(ctx context.Context, place Place, spec contract.Spec) ([]Program, attempt) {
	var programs []Program
	spec.Read = func(in contract.Input) contract.Result {
		v := in.Files.(*view)
		v.probes = make(map[string]Program)
		list, result := spec.Find(in)
		// Filtered units never reached Find, so these gaps are disjoint.
		if v.filteredUnits > 0 {
			if result.Status == "read" {
				result.Status = "partial"
			}
			result.Skipped += v.filteredUnits
		}
		programs = make([]Program, 0, min(len(list), 2000))
		for _, program := range list {
			program.Path = strings.TrimLeft(program.Path, "-@:+!")
			proof := v.probes[program.Path]
			proof.Key = program.Key
			if proof != program || program.Key == "" || program.Inode == 0 || !programPath(program.Path) || !programPath(program.Resolved) {
				if result.Status == "read" {
					result.Status = "partial"
				}
				result.Skipped++
				continue
			}
			if len(programs) == 2000 {
				result.Status = "truncated"
				result.Skipped++
				continue
			}
			programs = append(programs, program)
		}
		return result
	}
	search := r.runOne(ctx, place, spec, r.timeout, nil)
	switch search.Status {
	case "read", "partial", "truncated":
		if search.Reason != "budget_exhausted" {
			return programs, search
		}
	}
	return nil, search
}

func (t *collected) mergeGap(a attempt) {
	t.LinksOutside += a.linksOutside
	if a.Status == "" || a.Status == "read" || a.Status == "absent" {
		return
	}
	if a.reason != "" && t.AccessReason != "mount_changed" {
		t.AccessReason = a.reason
	}
	if a.Reason != "" && t.Reason != "budget_exhausted" {
		t.Reason = a.Reason
	}
	if t.Status == "read" || t.Status == "absent" {
		t.Status = "partial"
	}
	if a.Status == "truncated" {
		t.Status = "truncated"
	}
	t.Skipped += max(1, a.Skipped)
}

type attempt struct {
	contract.Result
	reason       string
	sideFailures int
	linksOutside int
}

func (r *Registry) runOne(parent context.Context, place Place, spec contract.Spec, timeout time.Duration, beforeBulk func()) attempt {
	if r.blocked[spec.Family] || parent.Err() != nil || !r.budget.Active() {
		return attempt{Result: truncated(1)}
	}
	// APT lends the search to other readers. Keep the overall deadline
	// live while its own timer is stopped.
	start := time.Now()
	deadline := r.budget.deadline
	if beforeBulk == nil && start.Add(timeout).Before(deadline) {
		deadline = start.Add(timeout)
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	l := &lease{budget: r.budget, ctx: ctx}
	var yield chan chan struct{}
	var timer *time.Timer
	if beforeBulk != nil {
		timer = time.AfterFunc(timeout, cancel)
		defer timer.Stop()
		yield = make(chan chan struct{})
		l.yield = yield
	}
	done := make(chan attempt, 1)
	go func() {
		result := attempt{Result: contract.Result{Status: "invalid"}}
		defer func() {
			if recover() != nil {
				result = attempt{Result: contract.Result{Status: "invalid"}}
			}
			l.finish(false)
			done <- result
		}()
		result = r.invoke(place, spec, l)
		if (result.reason == "path_changed" || result.reason == "close_failed") && l.Active() {
			l.finish(false)
			result = r.invoke(place, spec, l)
		}
	}()
	for {
		select {
		case resume := <-yield:
			remaining := timeout - time.Since(start)
			if !timer.Stop() || remaining <= 0 {
				cancel()
				continue
			}
			beforeBulk()
			timer.Reset(remaining)
			close(resume)
		case <-ctx.Done():
			// No forced goroutine termination in Go. Revocation is immediate,
			// cleanup belongs to the owner, and late results cannot be accepted.
			l.finish(true)
			r.blocked[spec.Family] = true
			return attempt{Result: truncated(1)}
		case result := <-done:
			if ctx.Err() != nil {
				r.blocked[spec.Family] = true
			}
			if !l.Active() {
				return attempt{Result: truncated(result.Skipped), reason: result.reason}
			}
			return result
		}
	}
}

// A manual exception to discovery_off applies only to the named input on
// that host. It cannot authorize another site or a container.
func (r *Registry) allowCMSComposer(place Place) bool {
	if place.Slot != identity.Host || place.application.Discovered {
		return r.cfg.Enabled("applications")
	}
	return r.configuredApps && slices.Contains(place.application.Covered, "composer.lock")
}

func (v *view) rejected() attempt {
	out := attempt{Result: contract.Result{Status: "unreadable"}, reason: v.reason}
	switch v.reason {
	case "path_changed", "close_failed":
		out.Status = "stale"
	case "mount_skipped", "wrong_root", "empty_root":
		out.Reason = v.reason
	}
	return out
}

// A CMS reader may also ask for Composer ownership evidence. Exclude the
// manifest both on direct requests and during final link resolution.
type cmsFiles struct {
	contract.View
	lock string
}

func (v cmsFiles) WithFile(p string, limits contract.Limits, read func(contract.File) error) error {
	if p == v.lock {
		return contract.ErrMasked
	}
	return v.View.WithFile(p, limits, read)
}

func (r *Registry) invoke(place Place, spec contract.Spec, l *lease) (out attempt) {
	mask := place.Slot == identity.Host && spec.Group == "cms" && slices.Contains(spec.Files, "@app/composer.lock") &&
		(place.application.CMSOnly != nil || !r.cfg.CheckApplication(config.Application{Discovered: place.application.Discovered}))
	if mask {
		spec.Files = slices.DeleteFunc(slices.Clone(spec.Files), func(p string) bool { return p == "@app/composer.lock" })
	}
	v := &view{lease: l, spec: spec, place: place}
	// Narrow the per-call view before opening the root. This also covers
	// metadata queries and links resolving to the otherwise permitted lock.
	composer := spec.Group == "cms" && slices.Contains(spec.Files, "@app/composer.lock")
	if composer && !r.allowCMSComposer(place) {
		v.spec.Files = slices.DeleteFunc(slices.Clone(spec.Files), func(p string) bool { return p == "@app/composer.lock" })
		composer = false
	}
	if !l.Active() {
		return attempt{Result: truncated(1)}
	}
	root, err := r.open(place, v)
	if err != nil {
		v.failure(err, false)
		return v.rejected()
	}
	defer func() {
		if err := root.Close(); err != nil {
			v.failure(err, true)
		}
		if v.failed {
			out = v.rejected()
		}
	}()
	v.fs = root
	if !l.Active() {
		return attempt{Result: truncated(1)}
	}
	input := contract.Input{Now: l.budget.Usage().Started.UTC(), Files: v, Budget: l, Names: r.names, Slot: place.Slot}
	input.CMSComposer = composer
	if spec.Group == "applications" || spec.Group == "cms" || spec.Family == "java" {
		input.Application, input.ApplicationKey = place.application.Dir, place.application.Key
	}
	if spec.Family == "jslock" && place.Slot == identity.Host {
		for _, name := range []string{"package-lock.json", "pnpm-lock.yaml", "composer.lock"} {
			if slices.Contains(place.application.Covered, name) {
				input.Covered = append(input.Covered, name)
			}
		}
	}
	if spec.Family == "ports" {
		input.NetworkPIDs = slices.Clone(place.NetworkPIDs)
	}
	if spec.Group == "tools" || spec.Family == "runtimes" || spec.Family == "programs" || spec.Family == "gobin" {
		input.Homes = slices.Clone(place.Homes)
	}
	if spec.Family == "programs" || spec.Family == "gobin" {
		input.Programs = slices.Clone(place.Programs)
	} else {
		v.place.Programs = nil
	}
	if mask {
		input.Files = cmsFiles{View: v, lock: input.Application + "/composer.lock"}
	}
	result := spec.Read(input)
	if mask && result.Status == "read" && len(result.Components) > 0 {
		// Managed extensions cannot be distinguished without the lock.
		result.Status = "partial"
	}
	if !validResult(spec, result) {
		return attempt{Result: contract.Result{Status: "invalid"}}
	}
	if result.Status == "read" && !v.primary && (len(result.Components) != 0 || len(result.Unproven) != 0) {
		return attempt{Result: contract.Result{Status: "invalid"}}
	}
	// File-level gaps are also counted by the tool reader. An additional
	// registry gap has no verified ecosystem and must reach every group.
	if !v.primary || v.invalid != 0 || v.skipped+v.partial > result.Skipped || v.checksumSkips != 0 {
		result.ToolResults = nil
	}
	// No registry-level failure is local to a proven Java archive.
	if !v.primary || v.invalid != 0 || v.skipped != 0 || v.partial != 0 || v.checksumSkips != 0 ||
		v.sideFailures != 0 || v.linkReason != "" {
		result.JavaTrees = nil
	}
	if v.skipped != 0 || v.invalid != 0 {
		result.Status = "truncated"
		result.Skipped = max(v.skipped, result.Skipped) + v.invalid
	}
	if v.partial > 0 {
		if result.Status != "truncated" {
			result.Status = "partial"
		}
		result.Skipped = max(result.Skipped, v.skipped+v.invalid+v.partial)
	}
	if v.checksumSkips != 0 {
		result.Status, result.Reason = "truncated", "budget_exhausted"
		result.Skipped = max(result.Skipped, v.checksumSkips)
	}
	if result.Status == "read" && !v.primary {
		result = contract.Result{Status: "absent"}
	}
	if v.linkReason != "" && result.Reason == "" {
		result.Reason = v.linkReason
	}
	return attempt{Result: result, sideFailures: v.sideFailures, linksOutside: v.linksOutside, reason: v.linkReason}
}

func validResult(spec contract.Spec, result contract.Result) bool {
	switch result.Reason {
	case "", "no_container_list", "identity_unknown", "list_changed", "rootless_unsupported", "wal_pending":
	case "conflicting_databases":
		if spec.Family != "rpm" || spec.Group != "packages" || spec.Kind != "package_database" || spec.Target != "packages:rpm" || result.Status != "invalid" {
			return false
		}
	default:
		return false
	}
	if spec.Kind != "package_database" && (result.Candidates != "" || len(result.Sources) != 0 || len(result.CandidateReasons) != 0) {
		return false
	}
	switch result.Candidates {
	case "", "read", "stale", "unavailable":
	default:
		return false
	}
	if len(result.CandidateReasons) > 1 || len(result.CandidateReasons) == 1 && result.CandidateReasons[0] != "lists_stale" {
		return false
	}
	for _, source := range result.Sources {
		switch source.Pocket {
		case "release", "security", "updates", "pro_infra", "pro_apps", "backports", "other":
		default:
			return false
		}
	}
	if result.Skipped < 0 {
		return false
	}
	switch result.Status {
	case "read":
		if result.Skipped != 0 {
			return false
		}
	case "partial":
	case "truncated":
		if result.Skipped == 0 {
			return false
		}
	case "absent", "unreadable", "invalid", "unsupported", "too_large", "stale", "not_collected":
		return len(result.Components) == 0 && len(result.Owners) == 0 && len(result.Unproven) == 0 && len(result.Sources) == 0 && result.Candidates == "" && len(result.CandidateReasons) == 0
	default:
		return false
	}
	refs := map[string]bool{}
	if !validComponents(result.Components, refs, 0) {
		return false
	}
	seen := map[componentID]bool{}
	for _, candidate := range result.Unproven {
		unique := refs
		id := key(candidate)
		if seen[id] {
			unique = map[string]bool{}
		}
		seen[id] = true
		if !validCandidate(candidate, unique) {
			return false
		}
	}
	for _, owner := range result.Owners {
		if owner.Inode == 0 || (owner.Instance != "" && !validDigest(string(owner.Instance))) {
			return false
		}
	}
	return true
}

func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validComponents(components []contract.Component, refs map[string]bool, depth int) bool {
	for _, c := range components {
		if depth > 32 || c.BOMRef == "" || c.Type == "" || c.Name == "" || refs[c.BOMRef] {
			return false
		}
		refs[c.BOMRef] = true
		if !validComponents(c.Components, refs, depth+1) {
			return false
		}
	}
	return true
}
