package main

import (
	"go/ast"
	goparser "go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func permitted(file string, src []byte) bool {
	f, err := goparser.ParseFile(token.NewFileSet(), file, src, 0)
	if err != nil || strings.Contains(string(src), "go:linkname") || strings.Contains(string(src), "go:embed") {
		return false
	}
	for _, s := range f.Imports {
		path, _ := strconv.Unquote(s.Path.Value)
		if s.Name != nil {
			return false
		}
		switch path {
		case "context", "encoding/json/jsontext", "io", "path", "regexp", "slices", "strconv", "strings":
		case "net":
			if file != "docker.go" {
				return false
			}
		case "net/http":
			if file != "docker.go" && file != "main.go" {
				return false
			}
		case "os", "bufio", "bytes":
			if file != "main.go" && file != "homes.go" {
				return false
			}
		case "crypto/rand", "encoding/hex", "encoding/json", "time":
			if file != "main.go" {
				return false
			}
		default:
			return false
		}
	}
	// Only direct, literal-bound calls, no method values for sensitive operations.
	approved := make(map[*ast.SelectorExpr]bool)
	literal := func(x ast.Expr, s string) bool {
		v, ok := x.(*ast.BasicLit)
		return ok && v.Value == strconv.Quote(s)
	}
	ident := func(x ast.Expr, s string) bool {
		v, ok := x.(*ast.Ident)
		return ok && v.Name == s
	}
	ok := true
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			s, is := x.Fun.(*ast.SelectorExpr)
			if !is {
				break
			}
			a := x.Args
			switch s.Sel.Name {
			case "Open":
				approved[s] = len(a) == 1 && ((file == "homes.go" && ident(s.X, "os") && literal(a[0], "/etc/passwd")) ||
					(file == "main.go" && ident(s.X, "dir") && literal(a[0], ".")))
			case "DialContext":
				approved[s] = file == "docker.go" && len(a) == 3 && literal(a[1], "unix") && literal(a[2], "/run/docker.sock")
			case "OpenRoot":
				approved[s] = file == "main.go" && len(a) == 1 && literal(a[0], "/var/lib/inventory-collector-containers")
			case "OpenFile", "Remove", "Rename":
				approved[s] = file == "main.go" && ident(s.X, "dir")
			case "RoundTrip":
				approved[s] = file == "docker.go" && len(a) == 1 && ident(a[0], "req")
			case "NewRequestWithContext":
				if len(a) != 4 {
					break
				}
				url, is := a[2].(*ast.BinaryExpr)
				approved[s] = file == "docker.go" && literal(a[1], "GET") && is && url.Op == token.ADD && literal(url.X, "http://docker") && ident(url.Y, "path") && ident(a[3], "nil")
			}
		case *ast.SelectorExpr:
			name := x.Sel.Name
			if slices.Contains([]string{"Method", "URL", "Host", "Header"}, name) {
				// No use as an assignment target, alias, or mutable subfield.
				ok = ok && name == "Header" && ident(x.X, "res")
			} else if slices.Contains([]string{"Open", "DialContext", "OpenRoot", "OpenFile", "Remove", "Rename", "RoundTrip", "NewRequestWithContext"}, name) {
				ok = ok && approved[x]
			} else if ident(x.X, "os") {
				ok = ok && slices.Contains([]string{"Root", "O_CREATE", "O_EXCL", "O_WRONLY", "Stderr", "Exit"}, name)
			} else if ident(x.X, "net") {
				ok = ok && (name == "Conn" || name == "Dialer")
			} else if ident(x.X, "http") {
				ok = ok && name == "Transport"
			} else if strings.HasPrefix(name, "Dial") || strings.HasPrefix(name, "Listen") || name == "Chdir" {
				ok = false
			}
		}
		return ok
	})
	return ok
}

func TestBoundaries(t *testing.T) {
	foreign := regexp.MustCompile(`(?i)\.(s|sx|c|h|cc|cpp|cxx|hh|hpp|m|f|for|f90|syso|swig|swigcxx)$`)
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if foreign.MatchString(path) || d.Type()&os.ModeSymlink != 0 {
			t.Errorf("foreign: %s", path)
		}
		if strings.HasSuffix(path, ".go") {
			data, err := os.ReadFile(path)
			if err != nil || !permitted(path, data) {
				t.Errorf("boundary: %s", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestGuardRejects(t *testing.T) {
	for _, probe := range []struct{ file, code string }{
		{"main.go", `import "example.org/m"`},
		{"main.go", `import "os/exec"`},
		{"main.go", `import "unsafe"`},
		{"main.go", `import "syscall"`},
		{"main.go", `import o "os"`},
		{"main.go", `import "os"; var x=os.Environ`},
		{"main.go", `import "os"; var x=os.StartProcess`},
		{"main.go", `import "os"; var x=os.WriteFile`},
		{"main.go", `import "os"; func f(){os.OpenRoot("/tmp")}`},
		{"homes.go", `import "os"; func f(){os.Open("/etc/shadow")}`},
		{"homes.go", `import "os"; func f(){os.Open(name)}`},
		{"docker.go", `func f(){req.Method="DELETE"}`},
		{"docker.go", `func f(){req.URL.Path="/version"}`},
		{"docker.go", `func f(){req.Host="other"}`},
		{"docker.go", `func f(){req.Header.Set("X", "other")}`},
		{"docker.go", `func f(){alias:=req; alias.Header=nil}`},
		{"docker.go", `import "net"; var x=net.Dial`},
		{"docker.go", `import "net"; func f(){new(net.Dialer).DialContext(ctx,"unix","/run/other")}`},
		{"docker.go", `import "net/http"; var x=http.Get`},
		{"docker.go", `import "net/http"; func f(){http.NewRequestWithContext(ctx,"POST","http://docker"+path,nil)}`},
	} {
		if permitted(probe.file, []byte("package main\n"+probe.code)) {
			t.Error(probe.code)
		}
	}
}
