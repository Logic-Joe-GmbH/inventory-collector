package detect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

func writeHostFile(t *testing.T, root, path, content string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The running kernel, the start and a restart that is due, each
// with a status; a missing flag means "not reported", never "no".
func TestHostState(t *testing.T) {
	now := time.Date(2026, 12, 10, 3, 12, 0, 0, time.UTC)
	running := func(d time.Duration) Uptime { return func() (time.Duration, error) { return d, nil } }
	root := t.TempDir()
	empty := ReadHostState(fsaccess.OS{}, root, now, nil)
	if empty.RunningKernel.Status != StatusAbsent || empty.BootedAt.Status != StatusUnreadable || empty.RebootRequired.Status != StatusAbsent {
		t.Fatalf("without the files: %+v", empty)
	}
	if empty.RebootRequired.Packages != nil || empty.RebootRequired.Since != "" {
		t.Errorf("a restart that is not reported says nothing more: %+v", empty.RebootRequired)
	}

	// Outside the unit (print over SSH) the kernel's own file.
	writeHostFile(t, root, osReleaseProcPath, "6.1.0-21-amd64\n")
	writeHostFile(t, root, rebootRequiredPath, "*** System restart required ***\n")
	since := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(root, rebootRequiredPath), since, since); err != nil {
		t.Fatal(err)
	}
	// 2025-12-10T01:32:17Z, given to the minute.
	state := ReadHostState(fsaccess.OS{}, root, now, running(now.Sub(time.Date(2025, 12, 10, 1, 32, 17, 0, time.UTC))))
	if state.RunningKernel != (RunningKernel{Status: StatusRead, Release: "6.1.0-21-amd64"}) {
		t.Errorf("kernel: %+v", state.RunningKernel)
	}
	if state.BootedAt != (BootedAt{Status: StatusRead, Value: "2025-12-10T01:32:00Z"}) {
		t.Errorf("start: %+v", state.BootedAt)
	}
	// The flag without the list of packages: required, packages not reported.
	if state.RebootRequired.Status != StatusRead || state.RebootRequired.Since != "2026-12-11T08:00:00Z" || state.RebootRequired.PackagesStatus != StatusAbsent {
		t.Errorf("restart: %+v", state.RebootRequired)
	}
	// In the unit the bound copy, which wins.
	writeHostFile(t, root, osReleaseBound, "6.1.0-22-amd64\n")
	if got := ReadHostState(fsaccess.OS{}, root, now, nil).RunningKernel.Release; got != "6.1.0-22-amd64" {
		t.Errorf("bound kernel release: %q", got)
	}

	writeHostFile(t, root, rebootRequiredPkgs, "linux-image-6.1.0-22-amd64\nlibc6\nlibc6\nNot A Package\n\n")
	state = ReadHostState(fsaccess.OS{}, root, now, nil)
	if got := state.RebootRequired; got.PackagesStatus != StatusRead || len(got.Packages) != 2 || got.Packages[0] != "libc6" || got.Packages[1] != "linux-image-6.1.0-22-amd64" {
		t.Errorf("packages: %+v", got)
	}

	// What does not have its form is invalid, not taken over.
	writeHostFile(t, root, osReleaseBound, "6.1.0 $(id)\n")
	state = ReadHostState(fsaccess.OS{}, root, now, running(40*365*24*time.Hour))
	if state.RunningKernel.Status != StatusInvalid || state.RunningKernel.Release != "" || state.BootedAt.Status != StatusInvalid {
		t.Errorf("invalid: %+v", state)
	}
	failing := func() (time.Duration, error) { return 0, os.ErrPermission }
	if got := ReadHostState(fsaccess.OS{}, root, now, failing).BootedAt; got != (BootedAt{Status: StatusUnreadable}) {
		t.Errorf("uptime not known: %+v", got)
	}
}

// Since 0.3.0 the build of the running kernel (/proc/sys/kernel/version): on
// Debian an update keeps the release and changes only the build. Trimmed,
// printable ASCII, at most 256 characters; otherwise, and without the file,
// it is not reported, and nothing else of the state changes for it.
func TestKernelVersion(t *testing.T) {
	now := time.Date(2026, 12, 10, 3, 12, 0, 0, time.UTC)
	root := t.TempDir()
	writeHostFile(t, root, osReleaseBound, "6.1.0-18-amd64\n")
	if got := ReadHostState(fsaccess.OS{}, root, now, nil).RunningKernel; got != (RunningKernel{Status: StatusRead, Release: "6.1.0-18-amd64"}) {
		t.Errorf("without the build: %+v", got)
	}

	// Outside the unit (print over SSH) the kernel's own file.
	debian := "#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)"
	writeHostFile(t, root, kernelVersionProcPath, "  "+debian+"\n")
	if got := ReadHostState(fsaccess.OS{}, root, now, nil).RunningKernel; got != (RunningKernel{Status: StatusRead, Release: "6.1.0-18-amd64", Version: debian}) {
		t.Errorf("Debian: %+v", got)
	}
	// In the unit the bound copy, which wins.
	ubuntu := "#101-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov  4 12:00:00 UTC 2024"
	writeHostFile(t, root, kernelVersionBound, ubuntu+"\n")
	if got := ReadHostState(fsaccess.OS{}, root, now, nil).RunningKernel.Version; got != ubuntu {
		t.Errorf("bound build: %q", got)
	}
	// Without the release the build is still reported.
	if err := os.Remove(filepath.Join(root, osReleaseBound)); err != nil {
		t.Fatal(err)
	}
	if got := ReadHostState(fsaccess.OS{}, root, now, nil).RunningKernel; got != (RunningKernel{Status: StatusAbsent, Version: ubuntu}) {
		t.Errorf("build without release: %+v", got)
	}

	for name, content := range map[string]string{
		"a control character": "#1 SMP\x1b[31m Debian",
		"not ASCII":           "#1 SMP Debian 6.1.76-1 (2024-02-01) ä",
		"longer than 256":     "#1 " + strings.Repeat("x", 254),
		"empty":               " \n",
		"larger than a read":  strings.Repeat("y", 2048),
	} {
		writeHostFile(t, root, kernelVersionBound, content)
		if got := ReadHostState(fsaccess.OS{}, root, now, nil).RunningKernel.Version; got != "" {
			t.Errorf("%s: %q, expected not reported", name, got)
		}
	}
	writeHostFile(t, root, kernelVersionBound, "#1 "+strings.Repeat("x", 253))
	if got := ReadHostState(fsaccess.OS{}, root, now, nil).RunningKernel.Version; len(got) != 256 {
		t.Errorf("256 characters are reported: %d", len(got))
	}
}
