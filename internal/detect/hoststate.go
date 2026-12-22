package detect

import (
	"errors"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

// What runs on the host now, beside what is installed: the running kernel, when
// the host started, and whether it asks for a restart. A
// corrected kernel package does not help while the old kernel still runs.
// Nothing is executed; the platform stores it and shows it.
const (
	// The unit binds this one file of /proc/sys in (ProcSubset=pid hides the
	// rest of /proc but the processes); outside the unit, for print over SSH,
	// the program reads it where the kernel puts it.
	osReleaseBound    = "/run/inventory-collector/osrelease"
	osReleaseProcPath = "/proc/sys/kernel/osrelease"
	// The build of the running kernel (uname -v), bound in on its own as well
	// (since 0.3.0). Debian names the version of the package there ("#1 SMP
	// PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)"), where the release keeps
	// the same name across updates; Ubuntu the number of the upload.
	kernelVersionBound    = "/run/inventory-collector/kernel-version"
	kernelVersionProcPath = "/proc/sys/kernel/version"
	rebootRequiredPath    = "/run/reboot-required"
	rebootRequiredPkgs    = "/run/reboot-required.pkgs"
	maxKernelBytes        = 256
	maxKernelVersion      = 256
	maxRebootPkgsBytes    = 256 << 10
	maxRebootPackages     = 2000
)

// Uptime says how long the host runs. The installed program asks the kernel
// (sysinfo(2), SystemUptime), without /proc; tests set a fixed one.
type Uptime func() (time.Duration, error)

var kernelReleasePattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+~-]{0,127}$`)

// HostState is sent as the member "host_state" of an inventory. Every part has
// a status like a target: read, absent (not there: for the restart this means
// "not reported", not "no"), unreadable or invalid.
type HostState struct {
	Livepatch      []Livepatch    `json:"livepatch,omitzero"`
	RunningKernel  RunningKernel  `json:"running_kernel"`
	BootedAt       BootedAt       `json:"booted_at"`
	RebootRequired RebootRequired `json:"reboot_required"`
}

// RunningKernel: the release of the kernel that runs (/proc/sys/kernel/osrelease)
// and, since 0.3.0, its build (/proc/sys/kernel/version): trimmed, printable
// characters only, at most 256; left out when the host does not give it (not
// reported). The build sits here, inside running_kernel, so that it is part of
// host_state_sha256 as every platform since 0.2.0 sums it: a restart into a new
// build of the same release is a change of the state of the host.
type RunningKernel struct {
	Status  string `json:"status"`
	Release string `json:"release,omitempty"`
	Version string `json:"version,omitempty"`
}

// BootedAt: when the host started, the current time less the uptime, to the
// minute, RFC 3339 in UTC. sysinfo(2) counts whole seconds, so the value moves
// by a second from run to run: it is not part of host_state_sha256.
type BootedAt struct {
	Status string `json:"status"`
	Value  string `json:"value,omitempty"`
}

// RebootRequired: Debian and Ubuntu mark a needed restart with
// /run/reboot-required and name the packages that ask for it in
// /run/reboot-required.pkgs. Status read: a restart is required since Since;
// absent: the host does not report one.
type RebootRequired struct {
	Status         string   `json:"status"`
	Since          string   `json:"since,omitempty"`
	Packages       []string `json:"packages,omitempty"`
	PackagesStatus string   `json:"packages_status,omitempty"`
}

// AllowHostStatePaths puts the files of the state of the host on the guard.
func AllowHostStatePaths(guard *fsaccess.Guard, root string) {
	for _, path := range []string{osReleaseBound, osReleaseProcPath, kernelVersionBound, kernelVersionProcPath, rebootRequiredPath, rebootRequiredPkgs} {
		guard.AllowDetection(filepath.Join(root, path))
	}
}

// statusOf: what a failed read says about the file.
func statusOf(err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return StatusAbsent
	}
	return StatusUnreadable
}

// ReadHostState reads the state of the host. Of each file only the one value is
// used; the text of /run/reboot-required stays here.
func ReadHostState(files fsaccess.FS, root string, now time.Time, uptime Uptime) HostState {
	var state HostState

	data, err := fsaccess.ReadLimited(files, filepath.Join(root, osReleaseBound), maxKernelBytes)
	if errors.Is(err, fs.ErrNotExist) {
		data, err = fsaccess.ReadLimited(files, filepath.Join(root, osReleaseProcPath), maxKernelBytes)
	}
	if err != nil {
		state.RunningKernel.Status = statusOf(err)
	} else if release := strings.TrimSpace(string(data)); kernelReleasePattern.MatchString(release) {
		state.RunningKernel = RunningKernel{Status: StatusRead, Release: release}
	} else {
		state.RunningKernel.Status = StatusInvalid
	}
	state.RunningKernel.Version = readKernelVersion(files, root)

	state.BootedAt.Status = StatusUnreadable
	if uptime != nil {
		if running, err := uptime(); err == nil {
			booted := now.Add(-running).UTC().Round(time.Minute)
			// Between 2000 and 2100: anything else is no time of a start.
			if running < 0 || booted.Year() < 2000 || booted.Year() >= 2100 {
				state.BootedAt.Status = StatusInvalid
			} else {
				state.BootedAt = BootedAt{Status: StatusRead, Value: booted.Format(time.RFC3339)}
			}
		}
	}

	flag := filepath.Join(root, rebootRequiredPath)
	if info, err := files.Stat(flag); err != nil {
		state.RebootRequired.Status = statusOf(err)
	} else if !info.Mode.IsRegular() {
		state.RebootRequired.Status = StatusInvalid
	} else {
		state.RebootRequired = RebootRequired{Status: StatusRead, Since: info.ModTime.UTC().Format(time.RFC3339)}
		packages, status := readRebootPackages(files, filepath.Join(root, rebootRequiredPkgs))
		state.RebootRequired.Packages, state.RebootRequired.PackagesStatus = packages, status
	}
	return state
}

// readKernelVersion reads the build of the running kernel: where the unit binds
// it in, else where the kernel puts it. Empty, that is not reported, when the
// file is not there or not readable, when it is longer than 256 characters
// after trimming, or when it holds anything but printable ASCII.
func readKernelVersion(files fsaccess.FS, root string) string {
	data, err := fsaccess.ReadLimited(files, filepath.Join(root, kernelVersionBound), maxKernelBytes*4)
	if errors.Is(err, fs.ErrNotExist) {
		data, err = fsaccess.ReadLimited(files, filepath.Join(root, kernelVersionProcPath), maxKernelBytes*4)
	}
	if err != nil {
		return ""
	}
	version := strings.TrimSpace(string(data))
	if len(version) > maxKernelVersion {
		return ""
	}
	for i := 0; i < len(version); i++ {
		if version[i] < 0x20 || version[i] > 0x7e {
			return ""
		}
	}
	return version
}

// readRebootPackages reads the names of the packages that ask for the restart:
// one per line, each in the form of a Debian package name; others are left out.
func readRebootPackages(files fsaccess.FS, path string) ([]string, string) {
	data, err := fsaccess.ReadLimited(files, path, maxRebootPkgsBytes)
	if err != nil {
		return nil, statusOf(err)
	}
	seen := map[string]bool{}
	var names []string
	for _, line := range strings.Split(string(data), "\n") {
		name := strings.TrimSpace(line)
		if name == "" || seen[name] || len(name) > 128 || !debNamePattern.MatchString(name) {
			continue
		}
		seen[name] = true
		names = append(names, name)
		if len(names) == maxRebootPackages {
			sort.Strings(names)
			return names, StatusTruncated
		}
	}
	sort.Strings(names)
	return names, StatusRead
}

type Livepatch struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// ReadLivepatch is called only by the direct host collector.
func ReadLivepatch() ([]Livepatch, string) {
	return livepatchState(fsaccess.ReadLivepatch())
}

func livepatchState(raw []fsaccess.Livepatch, err error) ([]Livepatch, string) {
	switch {
	case errors.Is(err, fsaccess.ErrTooLarge):
		return nil, StatusTruncated
	case errors.Is(err, errors.ErrUnsupported):
		return nil, "unsupported"
	case err != nil:
		return nil, StatusUnreadable
	}
	out := make([]Livepatch, len(raw))
	for i, p := range raw {
		out[i] = Livepatch{Name: p.Name, Enabled: p.Enabled}
	}
	return out, StatusRead
}
