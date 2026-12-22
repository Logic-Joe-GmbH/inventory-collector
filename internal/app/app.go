// Package app holds the subcommands. Everything the program touches from
// outside (files, clock, network trust) comes in through Env, so that tests
// can run the real commands against an imitated host.
package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/cms"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	registry "github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/setup"
	"github.com/logic-joe-gmbh/inventory-collector/internal/state"
	"github.com/logic-joe-gmbh/inventory-collector/internal/transport"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2

	maxAttempts       = 3
	collectionTimeout = 10 * time.Minute
)

var retryDelays = []time.Duration{5 * time.Second, 30 * time.Second}

// Env is the outside world of one invocation.
type Env struct {
	Livepatch   func() ([]detect.Livepatch, string)
	Probe       func() discover.Proof
	Store       func(dir string, now time.Time) (discover.Store, error)
	SearchFiles fsaccess.FS
	Args        []string
	Stdout      io.Writer
	Stderr      io.Writer
	Version     string

	Files fsaccess.FS
	Now   func() time.Time
	Sleep func(time.Duration)
	// UID is the effective user of the process; AdminUID owns the configuration.
	UID      int
	AdminUID uint32
	// SystemRoot and RootCAs are set by tests only.
	SystemRoot string
	RootCAs    *x509.CertPool
	// IsPerson tells accounts of persons from system and service accounts for the
	// discovery; nil: from uid 1000 on. Set by tests only.
	IsPerson func(uid uint32) bool
	// Uptime: how long the host runs (sysinfo(2)); tests set a fixed one.
	Uptime detect.Uptime
}

// RealEnv is the environment of the installed program.
func RealEnv(args []string, version string) Env {
	return Env{
		Args: args, Stdout: os.Stdout, Stderr: os.Stderr, Version: version,
		Probe: discover.SelfCheck, Livepatch: detect.ReadLivepatch,
		Store: func(dir string, now time.Time) (discover.Store, error) {
			if dir != discover.Output {
				return discover.Store{}, errors.New(discover.CheckFailed)
			}
			return discover.Installed(dir, "/etc/inventory-collector", 0, now)
		},
		Files: fsaccess.OS{}, Now: time.Now, Sleep: time.Sleep,
		UID: os.Geteuid(), AdminUID: 0, Uptime: detect.SystemUptime,
	}
}

const usage = `inventory-collector reports the software state of this host and can do nothing else.

  inventory-collector run [--config FILE]            collect and send
  inventory-collector print [--config FILE] [--pretty]
                                                     show exactly what would be sent; sends nothing
  inventory-collector check-config [--config FILE]   check the configuration and the files it names
  inventory-collector discover [--config FILE] [--dry-run]
                                                     find applications (lockfiles at the usual places);
                                                     reads, executes nothing, sends nothing
  inventory-collector version
`

// Run executes one subcommand and returns the exit code.
func Run(env Env) int {
	if len(env.Args) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return exitUsage
	}
	command, rest := env.Args[0], env.Args[1:]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(env.Stderr)
	configPath := flags.String("config", config.DefaultPath, "configuration file")
	pretty, dryRun, retry := false, false, false
	if command == "print" {
		flags.BoolVar(&pretty, "pretty", false, "indent the output for reading")
	}
	if command == "discover" {
		flags.BoolVar(&retry, "retry-if-changed", false, "resume only after a mount change")
		flags.BoolVar(&dryRun, "dry-run", false, "show what would be found; write nothing")
	}
	switch command {
	case "setup":
		if env.UID != 0 || setup.Run(rest, env.Stdout) != nil {
			fmt.Fprintln(env.Stderr, "setup: rejected installation state")
			return 1
		}
		return exitOK
	case "version":
		fmt.Fprintf(env.Stdout, "%s %s (%s, %s/%s)\n", CollectorName, env.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return exitOK
	case "run", "print", "check-config", "discover":
		if err := flags.Parse(rest); err != nil || flags.NArg() > 0 {
			fmt.Fprint(env.Stderr, usage)
			return exitUsage
		}
	default:
		fmt.Fprint(env.Stderr, usage)
		return exitUsage
	}

	session := &session{env: env, guard: fsaccess.NewGuard(env.Files)}
	var err error
	switch command {
	case "run":
		err = session.run(*configPath)
	case "print":
		err = session.print(*configPath, pretty)
	case "check-config":
		err = session.checkConfig(*configPath)
	case "discover":
		err = session.discover(*configPath, dryRun, retry)
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "%s: %v\n", CollectorName, err)
		return exitFailed
	}
	return exitOK
}

type session struct {
	env     Env
	guard   *fsaccess.Guard
	cfg     *config.Config
	started time.Time
	// What the last discovery found, and why its list could not be used;
	// discoverySetUp: this command must validate the discovery.
	found          discover.Found
	foundErr       error
	discoverySetUp bool
	legacyStatus   string
	livepatch      []detect.Livepatch
	patchStatus    string
}

func (s *session) options() detect.Options {
	options := detect.Options{SystemRoot: s.env.SystemRoot, AdminUID: s.env.AdminUID, Now: s.env.Now}
	if !s.legacyApplications(s.cfg) {
		options.VerifiedCMS = s.found.VerifiedCMS
		options.VerifiedJS = s.found.VerifiedJS
		if options.VerifiedJS == nil {
			options.VerifiedJS = map[string]detect.VerifiedLock{}
		}
	}
	return options
}

func (s *session) legacyApplications(cfg *config.Config) bool {
	return s.env.SystemRoot != "" && legacyFixtureVersion.MatchString(s.env.Version) && cfg.Collect == nil && !cfg.NoNames
}

// Only an unconfigured print on a host without any sign of installation
// may skip validation. An inaccessible or half-installed search still counts.
func (s *session) needsDiscovery() bool {
	if s.cfg.Collect != nil {
		return true
	}
	_, err := s.env.Files.Stat(s.cfg.DiscoveryDir)
	if !errors.Is(err, os.ErrNotExist) {
		return true
	}
	if s.env.SystemRoot != "" {
		return false
	}
	if len(s.env.Args) == 0 || s.env.Args[0] != "print" || s.cfg.DiscoveryDir != config.DefaultDiscoveryDir {
		return true
	}
	for _, name := range []string{"discovery-migration.pending", "discovery.uid", "discovery.start"} {
		if _, err := s.env.Files.Stat(filepath.Join(filepath.Dir(config.DefaultPath), name)); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// A manual TSV has no verified slots. Check readability within the old
// four MiB limit, but never project its rows into the modern inventory.
func (s *session) legacyListStatus(configPath string) string {
	cfg := s.cfg
	if cfg.DiscoveryOff {
		return detect.StatusNotCollected
	}
	path := filepath.Clean(cfg.ContainerList)
	for _, reserved := range []string{configPath, cfg.TokenFile, cfg.StateFile, cfg.LogFile, cfg.CAFile} {
		if path == filepath.Clean(reserved) {
			return detect.StatusUnreadable
		}
	}
	s.guard.AllowDetection(path)
	_, err := fsaccess.ReadLimited(s.guard, path, 4<<20)
	switch {
	case err == nil:
		return detect.StatusPartial
	case errors.Is(err, os.ErrNotExist):
		return detect.StatusAbsent
	case errors.Is(err, fsaccess.ErrTooLarge):
		return detect.StatusTooLarge
	default:
		return detect.StatusUnreadable
	}
}

// load reads the configuration and then fixes what may be opened at all.
func (s *session) load(path string) error {
	s.started = s.env.Now().UTC()
	s.guard.AllowCore(path)
	cfg, err := config.Load(s.guard, path, s.env.AdminUID)
	if err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			return errors.New("configuration: cannot read file")
		}
		return err
	}
	s.cfg = cfg
	cfg.MaxBodyBytes = min(cfg.MaxBodyBytes, registry.MaxInventory)
	s.discoverySetUp = s.needsDiscovery()
	if !s.discoverySetUp && s.env.SystemRoot == "" && cfg.ContainerList != "" {
		s.legacyStatus = s.legacyListStatus(path)
	}
	if cfg.Collect != nil || s.env.SystemRoot == "" {
		cfg.ContainerList = ""
	}
	if s.discoverySetUp {
		store, e := s.env.Store(cfg.DiscoveryDir, s.env.Now())
		if e == nil {
			s.found, e = store.Load(cfg)
		}
		if e != nil {
			s.foundErr = e
			cfg.ContainerList = ""
			fmt.Fprintf(s.env.Stderr, "%s: found applications are left out: cannot validate discovery\n", CollectorName)
		}
	}
	s.guard.AllowCore(cfg.TokenFile)
	s.guard.AllowCore(cfg.StateFile)
	s.guard.AllowCore(cfg.LogFile) // never read; allowed so that check-config can look at its directory
	if cfg.CAFile != "" {
		s.guard.AllowCore(cfg.CAFile)
	}
	detect.AllowPaths(s.guard, s.directConfig(), s.options())
	return nil
}

// collect returns the serialized content with its checksum, the number of
// components and incomplete targets. Both commands use the same byte budget.
func (s *session) collect() (content, int, []detect.Target, error) {
	patches, status := s.env.Livepatch()
	s.patchStatus = status
	if status == detect.StatusRead {
		s.livepatch = patches
	} else {
		s.livepatch = nil
		fmt.Fprintf(s.env.Stderr, "%s: livepatch: %s\n", CollectorName, status)
	}
	what, count, incomplete, err := s.collectOnce()
	if err == nil && !s.generationOK() {
		s.discardGeneration()
		return s.collectOnce()
	}
	return what, count, incomplete, err
}

func (s *session) discardGeneration() {
	s.found = discover.Found{}
	s.foundErr = discover.Stale
	s.cfg.ContainerList = ""
}

// Omit only empty legacy placeholders. A verified slot belongs to the
// enumeration even if its contents could not be collected.
func (s *session) includeTarget(t detect.Target) bool {
	return s.cfg.Collect != nil || t.Status != detect.StatusNotCollected ||
		t.Kind == detect.KindLockfile || t.Kind == detect.KindCMSExtensions ||
		strings.HasPrefix(t.ID, "container:") || len(t.Reasons) != 0 || t.Skipped != 0
}

func (s *session) hasContainerList() bool {
	for _, t := range s.found.Targets {
		if t.ID == "containers" && s.includeTarget(t) {
			return true
		}
	}
	return false
}

// A legacy TSV must not supply a second enumeration or overwrite a gap.
// Keep the original configuration for revalidation of the generation.
func (s *session) directConfig() *config.Config {
	cfg := *s.cfg
	// Use the wire selection before hiding configured applications from
	// direct readers. They can keep the selection active under no_names.
	if len(cfg.ProductRules) != 0 && len(cfg.EffectiveCollect()) == 0 {
		cfg.ProductRules = nil
	}
	if cfg.ContainerList != "" && s.hasContainerList() {
		cfg.ContainerList = ""
	}
	// Even a not_collected lockfile target would reveal the service name.
	// Only discovery can substitute salted keys for protected applications.
	if !cfg.HasConfiguredApplications() || s.env.SystemRoot == "" && cfg.NoNames {
		cfg.Applications = nil
	}
	return &cfg
}

// discoveryTargets: what became of the discovery and of the containers, as
// targets, so that the platform sees what was not collected.
func (s *session) discoveryTargets() []detect.Target {
	if !s.discoverySetUp {
		if s.legacyStatus != "" {
			return []detect.Target{{ID: "containers", Kind: detect.KindContainerList, Status: s.legacyStatus}}
		}
		return nil
	}
	status := detect.StatusRead
	switch {
	case errors.Is(s.foundErr, discover.Stale):
		status = detect.StatusStale
	case s.foundErr != nil:
		status = detect.StatusInvalid
	case s.found.Written.IsZero():
		status = detect.StatusAbsent
	case s.found.Limited:
		status = detect.StatusTruncated
	case s.found.Reason == "mount_skipped":
		status = detect.StatusNotCollected
	case s.found.Reason == "unreadable":
		status = detect.StatusUnreadable
	case s.found.Reason == "path_changed":
		status = detect.StatusStale
	case s.found.Reason != "" || s.found.SkippedHomes > 0 || s.found.SkippedPersons > 0 || s.found.CopyFailed > 0:
		// Home directories of persons with lockfiles were not looked into, or
		// lockfiles that were found could not be copied: nothing ends silently.
		status = detect.StatusPartial
	}
	var reasons []string
	if s.found.Reason != "" {
		reasons = []string{s.found.Reason}
	} else if s.foundErr != nil && status == detect.StatusInvalid {
		reasons = []string{discover.CheckFailed}
	}
	if unused, _ := s.found.Unused(s.cfg.CMSContentDirs); s.foundErr == nil && len(unused) > 0 {
		// An entry of cms_content_dirs without effect: never silent.
		reasons = []string{cms.ReasonContentDirUnused}
		if status == detect.StatusRead {
			status = detect.StatusPartial
		}
	}
	targets := []detect.Target{{ID: "discovery", Kind: detect.KindDiscovery, Status: status, Skipped: s.found.SkippedPersons + s.found.SkippedHomes + s.found.CopyFailed, Reasons: reasons}}
	if !s.hasContainerList() && s.cfg.ContainerList == "" && (s.found.Containers == discover.ContainersNotCollected || s.foundErr != nil || s.found.Reason != "") {
		targets = append(targets, detect.Target{ID: "containers", Kind: detect.KindContainerList, Status: detect.StatusNotCollected})
	}
	return targets
}

// Only alternate-root fixtures reproduce the pre-0.6 default envelope.
// The installed sender always declares its selection, even in a dev build.
var legacyFixtureVersion = regexp.MustCompile(`^0\.[0-5]\.`)

func (s *session) collectOnce() (content, int, []detect.Target, error) {
	ctx, cancel := context.WithTimeout(context.Background(), collectionTimeout)
	defer cancel()
	selected, hidden := s.cfg.EffectiveCollect(), s.cfg.NoNames
	configuredOnly := s.cfg.ConfiguredOnly()
	options := s.options()
	document, targets := detect.Collect(ctx, s.directConfig(), s.guard, options)
	s.found.ApplyPackageOffers(document, targets)
	if f := s.found.Document; f != nil {
		document.Components = append(document.Components, cloneTree(f.Components)...)
		bom.SortComponents(document.Components)
		document.Dependencies = append(document.Dependencies, f.Dependencies...)
		sort.Slice(document.Dependencies, func(i, j int) bool { return document.Dependencies[i].Ref < document.Dependencies[j].Ref })
		for _, t := range s.found.Targets {
			if !s.includeTarget(t) {
				continue
			}
			targets = append(targets, t)
		}
	}
	if s.cfg.NoNames {
		for i, c := range document.Components {
			var filtered []bom.Property
			for _, p := range c.Properties {
				if p.Name != detect.PropApplicationLabel && p.Name != detect.PropContainerNames {
					filtered = append(filtered, p)
				}
			}
			document.Components[i].Properties = filtered
		}
	}
	targets = append(targets, s.discoveryTargets()...)
	sort.Slice(targets, func(i, j int) bool { return targets[i].ID < targets[j].ID })
	hostState := detect.ReadHostState(s.guard, s.env.SystemRoot, s.env.Now(), s.env.Uptime)
	hostState.Livepatch = s.livepatch
	what, err := newContent(targets, document, hostState)
	if err != nil {
		return content{}, 0, nil, errors.New("the inventory could not be serialized")
	}
	// Recompute on fallback: a discarded generation supplies no measurements.
	what.started = s.started
	if s.found.Activation != "" && s.found.Started.Before(what.started) {
		what.started = s.found.Started
	}
	patchBytes, err := bom.Encode(s.livepatch)
	if err != nil {
		return content{}, 0, nil, errors.New("invalid livepatch data")
	}
	what.livepatchChecksum = bom.Checksum(append([]byte(s.patchStatus+"\n"), patchBytes...))
	if len(targets) > 10000 {
		return content{}, 0, nil, errors.New("too many targets")
	}
	if s.env.SystemRoot == "" || !legacyFixtureVersion.MatchString(s.env.Version) || s.cfg.Collect != nil || s.cfg.NoNames {
		what.configuredOnly = configuredOnly
		what.keyID = s.found.KeyID
		what.collect, what.noNames = &selected, &hidden
	}
	if s.found.Document != nil {
		body, err := newEnvelope(s.env.Version, s.cfg.HostLabel, what.started, maxSequence, what, true)
		if err != nil {
			return content{}, 0, nil, errors.New("invalid inventory")
		}
		if excess := len(body) - int(s.cfg.MaxBodyBytes); excess > 0 {
			targets = trimInventory(targets, document, s.found.Document, excess)
			short, err := newContent(targets, document, hostState)
			if err != nil {
				return content{}, 0, nil, errors.New("invalid inventory")
			}
			short.started, short.configuredOnly = what.started, what.configuredOnly
			short.livepatchChecksum, short.keyID, short.collect, short.noNames = what.livepatchChecksum, what.keyID, what.collect, what.noNames
			what = short
		}
	}
	var incomplete []detect.Target
	for _, target := range targets {
		if target.Status != detect.StatusRead {
			incomplete = append(incomplete, target)
		}
	}
	return what, bom.Count(document.Components), incomplete, nil
}

// reportIncomplete names the targets that were not read, so that the operator
// sees them on every run and not only in the platform.
func (s *session) reportIncomplete(incomplete []detect.Target) {
	for _, target := range incomplete {
		reasons := ""
		if len(target.Reasons) > 0 {
			reasons = " (" + strings.Join(target.Reasons, ", ") + ")" + remedyOf(target.Reasons)
		}
		fmt.Fprintf(s.env.Stderr, "%s: target %s was not read completely: %s%s\n", CollectorName, target.ID, target.Status, reasons)
	}
	unused, known := s.found.Unused(s.cfg.CMSContentDirs)
	if !known && s.foundErr == nil && !s.found.Written.IsZero() {
		fmt.Fprintf(s.env.Stderr, "%s: cms_content_dirs changed since the last discovery; it reads them on its next run\n", CollectorName)
	}
	for index := range s.cfg.CMSContentDirs {
		if status, ok := unused[index]; ok {
			fmt.Fprintf(s.env.Stderr, "%s: cms_content_dirs[%d] has no effect: %s\n", CollectorName, index, contentDirWhy(status))
		}
	}
	if s.cfg.Syft != nil {
		fmt.Fprintf(s.env.Stderr, "%s: %s\n", CollectorName, syftNotice(s.cfg))
	}
}

// syftNotice: the entry syft of the configuration is read, but nothing runs for it.
func syftNotice(cfg *config.Config) string {
	return fmt.Sprintf("syft is no longer run (since 0.5.0): the entry syft names %d directories, each reported as unsupported (target syft:<n>), and the platform keeps what it knew of them; the collector starts no other program",
		len(cfg.Syft.Targets))
}

func (s *session) roots() (*x509.CertPool, error) {
	if s.cfg.CAFile == "" {
		return s.env.RootCAs, nil
	}
	data, err := fsaccess.ReadLimited(s.guard, s.cfg.CAFile, 1<<20)
	if err != nil {
		return nil, errors.New("ca_file: cannot read certificate")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("ca_file: contains no certificate")
	}
	return pool, nil
}

func (s *session) print(configPath string, pretty bool) error {
	if err := s.load(configPath); err != nil {
		return err
	}
	what, count, incomplete, err := s.collect()
	if err != nil {
		return err
	}
	// No counter: print sends nothing and reads no state. A request that is
	// sent carries the same members plus "sequence".
	body, err := newEnvelope(s.env.Version, s.cfg.HostLabel, what.started, 0, what, true)
	if err != nil {
		return errors.New("the inventory could not be serialized")
	}
	if int64(len(body)) > s.cfg.MaxBodyBytes {
		return fmt.Errorf("the inventory has %d bytes, more than max_body_bytes allows", len(body))
	}
	output := body
	if pretty {
		if s.hasMeasurements() {
			values, err := s.measurements(0)
			if err != nil {
				return err
			}
			body, err = bom.Encode(struct {
				Inventory    json.RawMessage `json:"inventory"`
				Observations json.RawMessage `json:"observations"`
			}{body, values})
			if err != nil {
				return errors.New("the preview could not be formatted")
			}
		}
		var indented bytes.Buffer
		if json.Indent(&indented, body, "", "  ") != nil {
			return errors.New("the inventory could not be formatted")
		}
		output = indented.Bytes()
	}
	if _, err := s.env.Stdout.Write(append(output, '\n')); err != nil {
		return errors.New("the output could not be written")
	}
	s.reportIncomplete(incomplete)
	fmt.Fprintf(s.env.Stderr, "%s: nothing was sent. %d components, %d bytes, checksum %s. Only run reserves counters.\n",
		CollectorName, count, len(body), what.checksum)
	return nil
}

func (s *session) run(configPath string) error {
	if s.env.UID == 0 {
		return errors.New("run must not be started as root; use the unprivileged user of the service")
	}
	if err := s.load(configPath); err != nil {
		return err
	}
	cfg := s.cfg
	unlock, err := state.Lock(cfg.StateFile)
	if err != nil {
		return err
	}
	defer unlock()
	if s.found.Activation != "" {
		if !discover.Claim(filepath.Dir(cfg.StateFile), s.found.Activation) {
			s.discardGeneration()
		}
	}
	token, err := config.ReadToken(s.guard, cfg.TokenFile)
	if err != nil {
		return errors.New("token_file: cannot read valid token")
	}
	roots, err := s.roots()
	if err != nil {
		return err
	}
	client, err := transport.New(cfg.PlatformURL, token, s.env.Version, roots)
	if err != nil {
		return err
	}
	// Without the log on the host nothing is sent: it must open here, and the
	// line for a request must be written before the request leaves.
	journal, err := openJournal(cfg.LogFile, s.env.Stderr)
	if err != nil {
		return err
	}
	defer journal.close()

	what, _, incomplete, err := s.collect()
	if err != nil {
		return err
	}
	s.reportIncomplete(incomplete)
	current, found := state.Load(s.guard, cfg.StateFile)
	if !found {
		if _, err := s.env.Files.Stat(cfg.StateFile); !errors.Is(err, os.ErrNotExist) {
			return errors.New("state_file: cannot verify last counter")
		}
	}
	d := delivery{session: s, client: client, log: journal.write, current: current}
	return d.send(what)
}

// restartedSince: the host started again after the last accepted inventory.
// The start counts in whole seconds of uptime and is given to the minute, so it
// may move by a minute without a restart; a restart moves it by the time the
// host ran before, which is more. Unknown on either side: no restart is seen.
func restartedSince(remembered, now string) bool {
	before, errBefore := time.Parse(time.RFC3339, remembered)
	after, errAfter := time.Parse(time.RFC3339, now)
	if errBefore != nil || errAfter != nil {
		return false
	}
	moved := after.Sub(before)
	return moved > 2*time.Minute || moved < -2*time.Minute
}

// Both fixed invocations start with B, even when no retry was requested.
func (s *session) discover(configPath string, dryRun, retry bool) error {
	started := s.env.Now().UTC()
	time.Local = time.UTC
	budget := registry.NewBudget()
	proof := s.env.Probe()
	if !proof.SafeOutput || dryRun && retry {
		return errors.New(discover.CheckFailed)
	}
	if proof.Reason != "" {
		if !dryRun {
			store, err := s.env.Store(discover.Output, started)
			if err == nil && store.UID == proof.Accounts.UID && store.GID == proof.Accounts.GID {
				a, b, e := store.Begin(false, budget)
				if e == nil {
					_, _ = (discover.Scan{Now: s.env.Now, Store: store, Config: &config.Config{}, Attempt: a, Budget: b}).Run(proof.Reason)
				}
			}
		}
		return errors.New(proof.Reason)
	}
	// The second invocation without a marker finishes here, before even
	// opening the selection file. The unit always uses the fixed output.
	store, err := s.env.Store(discover.Output, started)
	if err != nil && !dryRun {
		return errors.New(discover.CheckFailed)
	}
	if !dryRun && (store.UID != proof.Accounts.UID || store.GID != proof.Accounts.GID) {
		return errors.New(discover.CheckFailed)
	}
	var a discover.Attempt
	if !dryRun {
		a, budget, err = store.Begin(retry, budget)
		if err != nil {
			return err
		}
		if budget == nil {
			return nil
		}
	}
	s.guard.AllowCore(configPath)
	cfg, err := config.Load(s.guard, configPath, s.env.AdminUID)
	if err != nil || !dryRun && cfg.DiscoveryDir != store.Dir {
		return errors.New("invalid discovery configuration")
	}
	result, err := (discover.Scan{Now: s.env.Now, Store: store, Config: cfg, Attempt: a, Budget: budget, Accounts: proof.Accounts, Root: s.env.SystemRoot, IsPerson: s.env.IsPerson, Files: s.env.SearchFiles, Dry: dryRun, Legacy: s.legacyApplications(cfg)}).Run("")
	if err != nil {
		return err
	}
	// What the discovery could not read of a CMS, with the reasons and without a path.
	for _, app := range result.Applications {
		for _, installation := range app.CMS {
			if installation.Status != "read" {
				reasons := strings.Join(installation.Reasons, ", ")
				if installation.Skipped > 0 {
					reasons = strings.TrimPrefix(reasons+", "+strconv.Itoa(installation.Skipped)+" extensions not reported", ", ")
				}
				fmt.Fprintf(s.env.Stderr, "%s: %s of %s not read completely: %s (%s)%s\n", CollectorName, installation.CMS, app.Label, installation.Status, reasons, remedyOf(installation.Reasons))
			}
		}
	}
	// An entry of cms_content_dirs without effect, with its number and path (on the host only).
	for index, status := range result.ContentDirs {
		if status != discover.ContentDirUsed {
			fmt.Fprintf(s.env.Stderr, "%s: cms_content_dirs[%d] has no effect: %s\n", CollectorName, index, contentDirWhy(status))
		}
	}
	if result.CMSRefused > 0 {
		fmt.Fprintf(s.env.Stderr, "%s: %d files of CMS extensions were not opened (refused names); those extensions have an unknown version\n", CollectorName, result.CMSRefused)
	}
	_, err = io.WriteString(s.env.Stdout, discover.Summary(result))
	return err
}
