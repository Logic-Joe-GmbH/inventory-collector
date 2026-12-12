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
	"math"
	"os"
	"runtime"
	"sort"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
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
	Args    []string
	Stdout  io.Writer
	Stderr  io.Writer
	Version string

	Files fsaccess.FS
	Now   func() time.Time
	Sleep func(time.Duration)
	// UID is the effective user of the process; AdminUID owns the configuration.
	UID      int
	AdminUID uint32
	// SystemRoot and RootCAs are set by tests only.
	SystemRoot string
	RootCAs    *x509.CertPool
	Syft       detect.SyftRunner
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
		Files: fsaccess.OS{}, Now: time.Now, Sleep: time.Sleep,
		UID: os.Geteuid(), AdminUID: 0, Syft: detect.RunSyft, Uptime: detect.SystemUptime,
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
	pretty, dryRun := false, false
	if command == "print" {
		flags.BoolVar(&pretty, "pretty", false, "indent the output for reading")
	}
	if command == "discover" {
		flags.BoolVar(&dryRun, "dry-run", false, "show what would be found; write nothing")
	}
	switch command {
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
		err = session.discover(*configPath, dryRun)
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "%s: %v\n", CollectorName, err)
		return exitFailed
	}
	return exitOK
}

type session struct {
	env   Env
	guard *fsaccess.Guard
	cfg   *config.Config
	// What the last discovery found, and why its list could not be used;
	// discoverySetUp: its directory exists (the installation made it).
	found          discover.Found
	foundErr       error
	discoverySetUp bool
}

// discoveryStaleAfter: the discovery runs before every daily run; a list older
// than this says that it failed since.
const discoveryStaleAfter = 72 * time.Hour

func (s *session) options() detect.Options {
	return detect.Options{SystemRoot: s.env.SystemRoot, AdminUID: s.env.AdminUID, Syft: s.env.Syft, Now: s.env.Now}
}

// load reads the configuration and then fixes what may be opened at all.
func (s *session) load(path string) error {
	s.guard.AllowCore(path)
	cfg, err := config.Load(s.guard, path, s.env.AdminUID)
	if err != nil {
		return err
	}
	s.cfg = cfg
	// What the command discover found becomes applications without a system. A
	// list that does not fit its form is left out as a whole, and the run says so.
	if !cfg.DiscoveryOff {
		if info, err := s.env.Files.Stat(cfg.DiscoveryDir); err == nil && info.IsDir {
			s.discoverySetUp = true
		}
		listPath, genDir := discover.Current(cfg.DiscoveryDir)
		s.guard.AllowCore(listPath)
		found, err := discover.Load(s.guard, listPath, genDir, s.env.AdminUID)
		if err != nil {
			s.foundErr = err
			fmt.Fprintf(s.env.Stderr, "%s: found applications are left out: %v\n", CollectorName, err)
		}
		s.found = found
		services := map[string]bool{}
		for _, app := range cfg.Applications {
			services[app.Service] = true
		}
		for _, app := range found.Applications {
			if !services[app.Service] {
				cfg.Applications = append(cfg.Applications, app)
			}
		}
	}
	s.guard.AllowCore(cfg.TokenFile)
	s.guard.AllowCore(cfg.StateFile)
	s.guard.AllowCore(cfg.LogFile) // never read; allowed so that check-config can look at its directory
	if cfg.CAFile != "" {
		s.guard.AllowCore(cfg.CAFile)
	}
	detect.AllowPaths(s.guard, cfg, s.options())
	return nil
}

// collect returns the serialized content with its checksum, the number of
// components and the targets that were not read completely. Should the body be
// larger than allowed, found applications go out without their dependencies
// first, so that the operating system and the packages still arrive.
func (s *session) collect() (content, int, []detect.Target, error) {
	what, count, incomplete, err := s.collectOnce(false)
	if err != nil || !s.hasFound() {
		return what, count, incomplete, err
	}
	probe, err := newEnvelope(s.env.Version, s.cfg.HostLabel, s.env.Now(), math.MaxInt64, what, true)
	if err != nil || int64(len(probe)) <= s.cfg.MaxBodyBytes {
		return what, count, incomplete, nil
	}
	fmt.Fprintf(s.env.Stderr, "%s: the inventory has %d bytes, more than max_body_bytes allows; found applications go out without their dependencies\n", CollectorName, len(probe))
	return s.collectOnce(true)
}

func (s *session) hasFound() bool {
	for _, app := range s.cfg.Applications {
		if app.Discovered {
			return true
		}
	}
	return false
}

// discoveryTargets: what became of the discovery and of the containers, as
// targets, so that the platform sees what was not collected.
func (s *session) discoveryTargets(headsOnly bool) []detect.Target {
	// Off, or never set up on this host (a setup by hand without the discovery):
	// nothing to say about it.
	if s.cfg.DiscoveryOff || !s.discoverySetUp {
		return nil
	}
	status := detect.StatusRead
	switch {
	case s.foundErr != nil:
		status = detect.StatusInvalid
	case s.found.Written.IsZero():
		status = detect.StatusAbsent
	case s.env.Now().Sub(s.found.Written) > discoveryStaleAfter:
		status = detect.StatusStale
	case s.found.Limited || headsOnly:
		status = detect.StatusTruncated
	case s.found.SkippedPersons > 0 || s.found.CopyFailed > 0:
		// Home directories of persons with lockfiles were not looked into, or
		// lockfiles that were found could not be copied: nothing ends silently.
		status = detect.StatusPartial
	}
	targets := []detect.Target{{ID: "discovery", Kind: detect.KindDiscovery, Status: status, Skipped: s.found.SkippedPersons}}
	if s.cfg.ContainerList == "" && s.found.Containers == discover.ContainersNotCollected {
		targets = append(targets, detect.Target{ID: "containers", Kind: detect.KindContainerList, Status: detect.StatusNotCollected})
	}
	return targets
}

func (s *session) collectOnce(headsOnly bool) (content, int, []detect.Target, error) {
	ctx, cancel := context.WithTimeout(context.Background(), collectionTimeout)
	defer cancel()
	options := s.options()
	options.FoundHeadsOnly = headsOnly
	document, targets := detect.Collect(ctx, s.cfg, s.guard, options)
	targets = append(targets, s.discoveryTargets(headsOnly)...)
	sort.Slice(targets, func(i, j int) bool { return targets[i].ID < targets[j].ID })
	what, err := newContent(targets, document, detect.ReadHostState(s.guard, s.env.SystemRoot, s.env.Now(), s.env.Uptime))
	if err != nil {
		return content{}, 0, nil, errors.New("the inventory could not be serialized")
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
		fmt.Fprintf(s.env.Stderr, "%s: target %s was not read completely: %s\n", CollectorName, target.ID, target.Status)
	}
}

func (s *session) roots() (*x509.CertPool, error) {
	if s.cfg.CAFile == "" {
		return s.env.RootCAs, nil
	}
	data, err := fsaccess.ReadLimited(s.guard, s.cfg.CAFile, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("ca_file: %w", err)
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
	body, err := newEnvelope(s.env.Version, s.cfg.HostLabel, s.env.Now(), 0, what, true)
	if err != nil {
		return errors.New("the inventory could not be serialized")
	}
	if int64(len(body)) > s.cfg.MaxBodyBytes {
		return fmt.Errorf("the inventory has %d bytes, more than max_body_bytes allows", len(body))
	}
	output := body
	if pretty {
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
	fmt.Fprintf(s.env.Stderr, "%s: nothing was sent. %d components, %d bytes, checksum %s. A run sends this body with a counter (\"sequence\") to %s%s, or, if nothing has changed since the last accepted inventory, the same members without \"targets\", \"bom\" and \"host_state\" to %s\n",
		CollectorName, count, len(body), what.checksum, s.cfg.PlatformURL, transport.PathSnapshots, transport.PathHeartbeats)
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
	token, err := config.ReadToken(s.guard, cfg.TokenFile)
	if err != nil {
		return err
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
	checksum := what.checksum
	current, found := state.Load(s.guard, cfg.StateFile)
	// A heartbeat only when nothing changed: the content, the state of the host,
	// and the start beyond what the clock of sysinfo moves it.
	heartbeat := found && current.ContentSHA256 == checksum && current.HostStateSHA256 == what.hostStateChecksum &&
		!restartedSince(current.BootedAt, what.bootedAt)
	resynchronized := false

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		now := s.env.Now()
		// Every request gets its own counter, and the counter is on disk before
		// the request leaves: a repeated request never reuses one.
		current.Sequence = state.Next(current, found, now)
		found = true
		if err := state.Save(cfg.StateFile, current); err != nil {
			return err
		}
		path, action := transport.PathSnapshots, "snapshot"
		if heartbeat {
			path, action = transport.PathHeartbeats, "heartbeat"
		}
		body, err := newEnvelope(s.env.Version, cfg.HostLabel, now, current.Sequence, what, !heartbeat)
		if err != nil {
			return errors.New("the inventory could not be serialized")
		}
		entry := journalEntry{
			Time: now.UTC().Format(time.RFC3339), Action: action, Sequence: current.Sequence,
			ContentSHA256: checksum, HostStateSHA256: what.hostStateChecksum, Target: client.Target(path), Bytes: len(body),
		}
		if int64(len(body)) > cfg.MaxBodyBytes {
			entry.Result = "not_sent_too_large"
			_ = journal.write(entry)
			return fmt.Errorf("the inventory has %d bytes, more than max_body_bytes allows; nothing was sent", len(body))
		}
		// The line is in the log before the request leaves. If it cannot be
		// written, nothing is sent.
		entry.Result = "sending"
		if err := journal.write(entry); err != nil {
			return fmt.Errorf("%w; nothing was sent", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), transport.RequestTimeout)
		status, postErr := client.Post(ctx, path, body)
		cancel()
		outcome := transport.Classify(status, heartbeat)
		entry.Status, entry.Result = status, outcome.String()
		if postErr != nil {
			entry.Result = postErr.Error()
		}
		if err := journal.write(entry); err != nil {
			return err
		}

		switch outcome {
		case transport.Accepted:
			if !heartbeat {
				current.ContentSHA256, current.HostStateSHA256 = checksum, what.hostStateChecksum
				current.BootedAt = what.bootedAt
				return state.Save(cfg.StateFile, current)
			}
			return nil
		case transport.FullRequired:
			heartbeat = false
		case transport.SequenceRejected:
			if resynchronized {
				return errors.New("the platform rejected the counter again; see the log")
			}
			resynchronized = true
			// The platform has seen a higher counter than this host remembers.
			// The clock in seconds is above every counter a host reaches.
			if unix := now.Unix(); unix > current.Sequence {
				current.Sequence = unix
			}
		case transport.Retry:
			if attempt < maxAttempts {
				s.env.Sleep(retryDelays[attempt-1])
			}
		default:
			return fmt.Errorf("the platform did not accept the %s: %s", action, entry.Result)
		}
	}
	return errors.New("the platform was not reached or did not accept; the next run tries again")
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

// discover finds the applications of the host and puts them where run and print
// read them. It runs as the administrator, in a unit of its own
// that may read and write nothing else; it executes nothing and sends nothing.
// The summary on stdout names numbers and labels, never a path.
func (s *session) discover(configPath string, dryRun bool) error {
	s.guard.AllowCore(configPath)
	cfg, err := config.Load(s.guard, configPath, s.env.AdminUID)
	if err != nil {
		return err
	}
	if cfg.DiscoveryOff {
		fmt.Fprintln(s.env.Stdout, "discovery=off")
		return nil
	}
	files := fsaccess.NewDiscovery(s.env.Files)
	discover.Allow(files, s.env.SystemRoot)
	salt, err := discover.Salt(cfg.DiscoveryDir, s.env.AdminUID, !dryRun)
	if err != nil {
		return err
	}
	result := discover.Find(files, discover.Options{
		SystemRoot:    s.env.SystemRoot,
		Exclude:       cfg.DiscoveryExclude,
		Include:       cfg.DiscoveryInclude,
		Configured:    discover.Configured(cfg),
		NoLabels:      cfg.DiscoveryNoLabels,
		ContainerList: cfg.ContainerList != "",
		Salt:          salt,
		IsPerson:      s.env.IsPerson,
	})
	if !dryRun {
		if result, err = discover.Write(files, cfg.DiscoveryDir, result, s.env.AdminUID); err != nil {
			return err
		}
		for _, reason := range result.CopyErrors {
			fmt.Fprintf(s.env.Stderr, "%s: lockfile not copied: %s\n", CollectorName, reason)
		}
	}
	_, err = io.WriteString(s.env.Stdout, discover.Summary(result))
	return err
}
