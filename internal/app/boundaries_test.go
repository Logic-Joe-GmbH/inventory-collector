package app

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

// What the collector cannot do is not a matter of configuration: the code for
// it does not exist. This test reads the sources of the program and fails if a
// package appears where it has no business.
func TestTheProgramHasNoCodeForWhatItMustNotDo(t *testing.T) {
	root := filepath.Join(testhost.Testdata(), "..")
	// Package → the only files that may import it.
	restricted := map[string][]string{
		"net/http":  {"internal/transport/transport.go"},
		"net":       {"internal/transport/transport.go"},
		"os/exec":   {"internal/detect/syft.go"},
		"os/user":   {},
		"os/signal": {},
		"plugin":    {},
		"net/rpc":   {},
		"unsafe":    {},
	}
	forbiddenCalls := []string{
		"net.Listen", "ListenAndServe", "http.Serve", ".Accept(", "ListenPacket", "ListenConfig", // no listening port
		"os.Getenv", "os.Environ", "os.LookupEnv", "os.ExpandEnv", // no environment variables
		"os.Hostname", "net.Interfaces", "InterfaceAddrs", // no host names, no addresses
		"filepath.Walk", "filepath.WalkDir", "fs.WalkDir", "filepath.Glob", // no searching
		"os.Chmod", "os.Chown", "syscall.Exec", "os.StartProcess",
	}
	// Reading files: only through internal/fsaccess, where the guard and the
	// record of opened paths sit. Call → the only files that may use it.
	readers := map[string][]string{
		"os.Open(":     {"internal/fsaccess/fsaccess.go", "internal/state/state.go"},                                                           // state: the directory, to make a rename durable
		"os.OpenFile(": {"internal/fsaccess/fsaccess.go", "internal/state/state.go", "internal/app/journal.go", "internal/discover/output.go"}, // discover: writes its copies and list, never opens to read
		"os.ReadFile(": {},
		"os.ReadDir(":  {"internal/fsaccess/fsaccess.go"},
		"os.Stat(":     {},
		"os.Lstat(":    {"internal/fsaccess/fsaccess.go"},
		"os.ReadLink(": {},
		"os.DirFS(":    {},
		"ioutil.":      {},
	}
	checked := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(root, path)
		relative = filepath.ToSlash(relative)
		if entry.IsDir() {
			if strings.HasPrefix(entry.Name(), ".") && relative != "." || relative == "dist" || relative == "internal/testhost" || relative == "internal/tools" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		checked++
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			name, _ := strconv.Unquote(spec.Path.Value)
			allowed, limited := restricted[name]
			if !limited {
				continue
			}
			ok := false
			for _, candidate := range allowed {
				ok = ok || candidate == relative
			}
			if !ok {
				t.Errorf("%s imports %s", relative, name)
			}
		}
		for _, spec := range file.Imports {
			name, _ := strconv.Unquote(spec.Path.Value)
			if first, _, _ := strings.Cut(name, "/"); strings.Contains(first, ".") && !strings.HasPrefix(name, "github.com/logic-joe-gmbh/inventory-collector/") {
				t.Errorf("%s imports %s: the program uses the standard library only", relative, name)
			}
		}
		source, err := readSource(path)
		if err != nil {
			return err
		}
		for _, call := range forbiddenCalls {
			if strings.Contains(source, call) {
				t.Errorf("%s uses %s", relative, call)
			}
		}
		for call, allowed := range readers {
			if !strings.Contains(source, call) {
				continue
			}
			ok := false
			for _, candidate := range allowed {
				ok = ok || candidate == relative
			}
			if !ok {
				t.Errorf("%s uses %s: files are read through internal/fsaccess only", relative, call)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 15 {
		t.Fatalf("only %d source files were checked", checked)
	}
}
