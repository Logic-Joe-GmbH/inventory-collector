package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// shellScripts lists every shell script of the module, outside the build output and caches.
func shellScripts(t *testing.T) []string {
	t.Helper()
	var scripts []string
	err := filepath.WalkDir(moduleDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".cache", "dist", "dist-verify":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(entry.Name(), ".sh") {
			scripts = append(scripts, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return scripts
}

// Every shell script begins with its interpreter on the first line, and the shells of Debian
// and Ubuntu read it without a syntax error. Nothing stands before the first line, also not a
// command that sh would still run.
func TestEveryShellScriptIsWellFormed(t *testing.T) {
	scripts := shellScripts(t)
	names := map[string]bool{}
	for _, script := range scripts {
		names[filepath.ToSlash(strings.TrimPrefix(script, moduleDir+string(filepath.Separator)))] = true
	}
	for _, needed := range []string{"deploy/install/install.sh", "deploy/install/uninstall.sh", "scripts/sign-release.sh"} {
		if !names[needed] {
			t.Fatalf("%s is not among the scripts found: %v", needed, names)
		}
	}
	shells := []string{"sh"}
	if _, err := exec.LookPath("dash"); err == nil {
		shells = append(shells, "dash")
	} else {
		t.Log("dash is not installed here; only sh -n")
	}
	for _, script := range scripts {
		data, err := os.ReadFile(script)
		if err != nil {
			t.Fatal(err)
		}
		if first, _, _ := strings.Cut(string(data), "\n"); first != "#!/bin/sh" {
			t.Errorf("%s: the first line is %q, not #!/bin/sh", script, first)
		}
		for _, shell := range shells {
			if output, err := exec.Command(shell, "-n", script).CombinedOutput(); err != nil || len(output) > 0 {
				t.Errorf("%s -n %s: %v %s", shell, script, err, output)
			}
		}
	}
}

// The scripts on the server, started with an argument they refuse, stop with exactly one line,
// "Abbruch: …", on stderr and nothing on stdout: no command runs before its definition, no
// "not found" comes first. Neither gets past the check of its arguments, as root or not.
func TestTheServerScriptsStopWithOneLine(t *testing.T) {
	for _, c := range []struct {
		script string
		args   []string
	}{
		{"deploy/install/install.sh", nil},
		{"deploy/install/install.sh", []string{"--unknown"}},
		{"deploy/install/uninstall.sh", []string{"--unknown"}},
	} {
		command := exec.Command("sh", append([]string{filepath.Join(moduleDir, c.script)}, c.args...)...)
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		err := command.Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			t.Errorf("%s %v: %v", c.script, c.args, err)
		}
		lines := strings.Split(strings.TrimSuffix(stderr.String(), "\n"), "\n")
		if stdout.Len() > 0 || len(lines) != 1 || !strings.HasPrefix(lines[0], "Abbruch: ") {
			t.Errorf("%s %v: stdout %q, stderr %q", c.script, c.args, stdout.String(), stderr.String())
		}
	}
}
