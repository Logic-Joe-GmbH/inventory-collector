package app

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// moduleDir is the directory of the module; modulePath its path.
var moduleDir = filepath.Join("..", "..")

const modulePath = "github.com/logic-joe-gmbh/inventory-collector"

// Package → the only files of the program that may import it. Nothing that starts another
// program: not os/exec, and none of the packages of the standard library that use it
// (net/http/cgi, go/build, go/importer); nothing that listens on its own (net/http/httptest).
var restrictedImports = map[string][]string{
	"net/http":          {"internal/transport/transport.go"},
	"net":               {"internal/transport/transport.go"},
	"os/exec":           {},
	"net/http/cgi":      {},
	"net/http/httptest": {},
	"go/build":          {},
	"go/importer":       {},
	"os/user":           {},
	"os/signal":         {},
	"plugin":            {},
	"net/rpc":           {},
	"unsafe":            {},
	"io/ioutil":         {},
	"C":                 {}, // cgo: code in another language
	"runtime/cgo":       {},
}

func TestReaderContractBoundaries(t *testing.T) {
	check := func(family, src string, reject bool) {
		t.Helper()
		problems := readerViolations(family+"/x.go", []byte("package x\n"+src))
		if reject != (len(problems) != 0) {
			t.Errorf("%s %s: %v", family, src, problems)
		}
	}
	for _, src := range []string{
		"func init() {}", "func f(){ print(1) }", "func f(){ println(2) }",
		"import a \"fmt\"\nfunc f(){ _ = a.Printf }",
		"var x = []int{1}", "var x = 1", "var x int",
		"import a \"errors\"\nconst q = \"x\"\nvar e = a.New(q)",
		"import a \"errors\"\nvar e = a.New(\"x\")\nfunc f(){ e = nil }",
		"import a \"regexp\"\nvar re = a.MustCompile(\"x\")\nfunc f(){ re = nil }",
		"import a \"bytes\"\nfunc f(){ _ = (*a.Buffer).ReadFrom }",
		"import a \"debug/elf\"\nfunc f(){ _ = a.Open }",
	} {
		check("cargo", src, true)
	}
	for _, name := range []string{"ReadAll", "Copy", "CopyN", "CopyBuffer"} {
		check("apt", "import a \"io\"\nfunc f(){ _ = a."+name+" }", true)
	}
	for _, use := range []string{"Now", "Parse", "Unix(0,0)", "Unix", "Date", "Local", "After", "LoadLocation", "Time{}.Local()", "Time{}.In(a.UTC)", "Date(1,1,1,0,0,0,0,nil)", "ParseInLocation(\"\",\"\",nil)"} {
		check("apt", "import a \"time\"\nfunc f(){ _ = a."+use+" }", true)
	}
	for _, src := range []string{
		"import e \"errors\"\nvar x = e.New(\"x\")", "import r \"regexp\"\nvar x = r.MustCompile(\"x\")",
		"import a \"time\"\nfunc f(){ _ = a.Unix(1,0).UTC(); _ = a.Date(1,1,1,0,0,0,0,a.UTC); _,_ = a.ParseInLocation(a.RFC3339,\"\",a.UTC) }",
		"func f(){ _ = in.Names.Local }",
	} {
		check("apt", src, false)
	}
	for family, parsers := range map[string]string{
		"tools": "jslock pypi gobin cargo", "programs": "gobin cargo", "rpm/reader": "rpm/sqlite rpm/header rpm/bdb",
		"typo3": "cmscommon", "drupal": "cmscommon", "magento": "cmscommon", "joomla": "cmscommon",
		"shopware5": "cmscommon", "wordpress": "cmscommon", "shopware": "cmscommon",
		"firstspirit": "cmscommon java",
	} {
		for _, parser := range strings.Fields(parsers) {
			src := "import p " + strconv.Quote(modulePath+"/internal/readers/"+parser) + "\nfunc f(){ _ = p.Parse }"
			check(family, src, false)
			check("apt", src, true)
		}
	}
	check("cmscommon", "import \"os\"", true)
}

func TestReaderContractResultTypes(t *testing.T) {
	check := func(family, pkg, alias, selector, suffix string, allow bool) {
		t.Helper()
		file := family + "/x.go"
		name := alias
		if name == "" {
			name = "contract"
		}
		src := "package x\nimport " + alias + " " + strconv.Quote(pkg) + "\nfunc f(){ _ = " + name + "." + selector + suffix + " }"
		got := readerViolations(file, []byte(src))
		want := file + " uses " + pkg + "." + selector + ": check readerSelectors in app/boundaries_test.go"
		if allow && len(got) != 0 || !allow && (len(got) != 1 || got[0] != want) {
			t.Errorf("%s allow=%t %s: %v", file, allow, src, got)
		}
	}
	const contract = modulePath + "/internal/readers/contract"
	for _, family := range []string{"tools", "java", "cargo"} {
		for _, alias := range []string{"", "c"} {
			check(family, contract, alias, "ToolResult", "{}", family == "tools")
			check(family, contract, alias, "JavaTree", "{}", family == "java")
			check(family, contract, alias, "JavaTrees", "{}", family == "java")
			check(family, contract, alias, "NewCounter", "()", false)
		}
		check(family, modulePath+"/internal/identity", "contract", "New", "", false)
		for _, name := range []string{"ToolResult", "JavaTree", "JavaTrees"} {
			check(family, modulePath+"/internal/identity", "contract", name, "{}", false)
		}
	}
}

// Packages that may only be imported under their own name: no alias, no dot import.
var ownName = map[string]bool{
	"os": true, "os/exec": true, "syscall": true, "unsafe": true, "net": true, "net/http": true,
	"path/filepath": true, "io/fs": true,
}

// syscallNames: everything of the package syscall the program may use. Opening, reading,
// locking and the uptime; nothing that starts a process (Exec, ForkExec, StartProcess), no
// raw system call (Syscall, RawSyscall and their kin), nothing else. A name not on the
// list fails the check.
//
// Opening by a system call (Open, Openat) and the file around a descriptor (os.NewFile) are
// allowed only in internal/fsaccess/dir.go, behind the guard: anywhere else they would read past
// it.
var syscallNames = map[string][]string{
	"": {
		"EINVAL", "ELOOP", "ENOTSUP", "Flock", "LOCK_EX", "LOCK_NB", "LOCK_UN",
		"O_CLOEXEC", "O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK", "O_RDONLY", "Stat_t", "Sysinfo", "Sysinfo_t",
	},
	"internal/discover/selfcheck_linux.go": {"Socket", "AF_UNIX", "AF_INET", "AF_NETLINK", "SOCK_STREAM", "EAFNOSUPPORT", "Close", "Connect", "SockaddrUnix", "EPERM", "Access", "EACCES"},
	"internal/fsaccess/dir.go":             {"Open", "Openat", "Close"},
	"internal/fsaccess/root_linux.go":      {"Fstatfs", "Statfs_t", "EMFILE", "ENFILE"},
	"internal/fsaccess/mounts_linux.go":    {"ESRCH"},
}

// Names of packages (path.Name) the program never uses, resolved through the syntax tree: a
// line break, an alias or a value does not hide them.
var forbiddenNames = map[string]bool{}

func init() {
	for _, name := range []string{
		"os.StartProcess", "syscall.Exec", "syscall.ForkExec", "syscall.StartProcess", // no other program
		"net.Listen", "net.ListenPacket", "net.ListenConfig", "net.ListenTCP", "net.ListenUDP", // no listening port
		"net.ListenUnix", "net.ListenUnixgram", "net.ListenIP", "net.ListenMulticastUDP", "net.FileListener",
		"net/http.ListenAndServe", "net/http.ListenAndServeTLS", "net/http.Serve", "net/http.ServeTLS",
		"os.Getenv", "os.Environ", "os.LookupEnv", "os.ExpandEnv", "os.Setenv", "os.Unsetenv", "os.Clearenv", // no environment
		"os.UserHomeDir", "os.UserConfigDir", "os.UserCacheDir", "os.TempDir", // they read the environment too
		"os.Hostname", "net.Interfaces", "net.InterfaceAddrs", "net.InterfaceByName", "net.InterfaceByIndex", // no host names, no addresses
		"path/filepath.Walk", "path/filepath.WalkDir", "path/filepath.Glob", "io/fs.WalkDir", "io/fs.Glob", // no searching
		"os.Chmod", "os.Chown", "os.Lchown",
	} {
		forbiddenNames[name] = true
	}
}

// Methods have no package to resolve: their names are searched in the code without comments.
var forbiddenMethods = []string{".Accept(", ".ListenAndServe", ".Serve(", "StartProcess(", "ListenPacket(", ".Glob("}

// Reading files: only through internal/fsaccess, where the guard and the record of opened
// paths sit. Name → the only files that may use it.
var readers = map[string][]string{
	"os.Open":     {"internal/fsaccess/fsaccess.go", "internal/state/state.go"},                                                           // state: the directory, to make a rename durable
	"os.OpenFile": {"internal/fsaccess/fsaccess.go", "internal/state/state.go", "internal/app/journal.go", "internal/discover/output.go"}, // discover: exclusive generation writes only
	"os.ReadFile": {},
	"os.ReadDir":  {"internal/fsaccess/fsaccess.go"},
	"os.Stat":     {},
	"os.Lstat":    {"internal/fsaccess/fsaccess.go"},
	"os.Readlink": {"internal/fsaccess/fsaccess.go"},
	"os.DirFS":    {},
	// Only the checked root may anchor the walk. No path-based statfs.
	"os.OpenRoot":   {"internal/fsaccess/root_linux.go", "internal/setup/setup.go"},
	"os.Root":       {"internal/fsaccess/root_linux.go", "internal/setup/setup.go"},
	"os.OpenInRoot": {},
	"os.NewFile":    {"internal/fsaccess/dir.go"},
}

// foreignCode: files the go tool builds or links besides Go (assembly could make any system
// call, C could do anything).
var foreignCode = regexp.MustCompile(`\.(s|S|sx|c|h|cc|cpp|cxx|hh|hpp|m|f|F|for|f90|syso|swig|swigcxx)$`)

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func forbiddenRootMethod(name string) bool {
	switch name {
	case "Create", "OpenFile", "WriteFile", "Remove", "RemoveAll", "Rename", "Mkdir", "MkdirAll",
		"Symlink", "Link", "Chmod", "Chown", "Lchown", "Chtimes", "Truncate", "Write", "WriteAt",
		"WriteString", "FS", "ReadFile":
		return true
	}
	return false
}

func mentionsOSRoot(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(node ast.Node) bool {
		if sel, ok := node.(*ast.SelectorExpr); ok && sel.Sel.Name == "Root" {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "os" {
				found = true
			}
		}
		return !found
	})
	return found
}

// boundaryViolations checks one source file of the program (relative: its path in the
// module) and returns what it does that the program must not do.
func boundaryViolations(module, relative string, source []byte) []string {
	var problems []string
	file, err := parser.ParseFile(token.NewFileSet(), relative, source, parser.ParseComments)
	if err != nil {
		return []string{relative + " does not parse: " + err.Error()}
	}
	fsAccess := strings.HasPrefix(relative, "internal/fsaccess/")
	names := map[string]string{} // local name of an import → its path
	for _, spec := range file.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		if path == module+"/internal/setup" && relative != "internal/app/app.go" {
			problems = append(problems, relative+" imports root-only setup")
		}
		if allowed, limited := restrictedImports[path]; limited && !contains(allowed, relative) || fsAccess && (path == "reflect" || path == "text/template" || path == "html/template") {
			problems = append(problems, relative+" imports "+path)
		}
		if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") && path != module && !strings.HasPrefix(path, module+"/") {
			problems = append(problems, relative+" imports "+path+": the program uses the standard library only")
		}
		name := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			if ownName[path] {
				problems = append(problems, relative+" imports "+path+" as "+spec.Name.Name)
			}
			name = spec.Name.Name
		}
		names[name] = path
	}
	allowedCalls := map[*ast.SelectorExpr]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				var buf bytes.Buffer
				if format.Node(&buf, token.NewFileSet(), call) == nil {
					switch buf.String() {
					case "syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)", "syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)", "syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_STREAM, 0)",
						`syscall.Connect(1, &syscall.SockaddrUnix{Name: "/run/systemd/journal/stdout"})`, `syscall.Access("/dev/hugepages", 2)`, "syscall.Close(fd)", "os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)":
						allowedCalls[sel] = true
					}
				}
			}
		}
		if fsAccess {
			switch n := node.(type) {
			case *ast.TypeSpec:
				if n.Assign.IsValid() && mentionsOSRoot(n.Type) {
					problems = append(problems, relative+" aliases os.Root")
				}
			case *ast.StructType:
				for _, field := range n.Fields.List {
					if len(field.Names) == 0 && mentionsOSRoot(field.Type) {
						problems = append(problems, relative+" embeds os.Root")
					}
				}
			case *ast.InterfaceType:
				for _, method := range n.Methods.List {
					for _, name := range method.Names {
						if forbiddenRootMethod(name.Name) {
							problems = append(problems, relative+" declares forbidden method "+name.Name)
						}
					}
				}
			}
		}

		selector, ok := node.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		// Fields and method expressions can reach the anchor from any
		// file. Keep the existing file-specific package function permits.
		ident, ok := selector.X.(*ast.Ident)
		if strings.HasPrefix(relative, "internal/setup/") && forbiddenRootMethod(selector.Sel.Name) {
			if relative != "internal/setup/setup.go" || !contains([]string{"OpenFile", "Write", "ReadFile", "Chmod", "Chown", "Remove", "Rename"}, selector.Sel.Name) {
				if relative != "internal/setup/config.go" || !contains([]string{"Write", "WriteString"}, selector.Sel.Name) {
					problems = append(problems, relative+" uses forbidden setup operation "+selector.Sel.Name)
				}
			}
		}
		if fsAccess && forbiddenRootMethod(selector.Sel.Name) {
			if !ok || ident.Obj != nil || !contains(readers[names[ident.Name]+"."+selector.Sel.Name], relative) {
				problems = append(problems, relative+" uses forbidden selector "+selector.Sel.Name)
			}
		}
		if !ok || ident.Obj != nil {
			return true // a value, not a package
		}
		path, ok := names[ident.Name]
		if !ok {
			return true
		}
		qualified := path + "." + selector.Sel.Name
		if relative == "internal/discover/output.go" && qualified == "os.OpenFile" && !allowedCalls[selector] {
			problems = append(problems, "only exclusive output writes are allowed")
		}
		if relative == "internal/discover/selfcheck_linux.go" && path == "syscall" && contains([]string{"Socket", "Connect", "Access", "Close"}, selector.Sel.Name) && !allowedCalls[selector] {
			problems = append(problems, "invalid self check call "+qualified)
		}
		if path == "syscall" && !contains(syscallNames[""], selector.Sel.Name) && !contains(syscallNames[relative], selector.Sel.Name) {
			problems = append(problems, relative+" uses "+qualified+", which is not on the list of syscall")
		}
		if forbiddenNames[qualified] {
			problems = append(problems, relative+" uses "+qualified)
		}
		if allowed, limited := readers[qualified]; limited && !contains(allowed, relative) {
			problems = append(problems, relative+" uses "+qualified+": files are read through internal/fsaccess only")
		}
		return true
	})
	if strings.Contains(string(source), "go:linkname") {
		problems = append(problems, relative+" uses go:linkname")
	}
	code := withoutComments(string(source))
	for _, call := range forbiddenMethods {
		if strings.Contains(code, call) {
			problems = append(problems, relative+" uses "+call)
		}
	}
	sort.Strings(problems)
	return problems
}

// goVersionLine: the lines of go.mod besides the module, the version of Go and of its toolchain.
var goVersionLine = regexp.MustCompile(`^(go [0-9]+\.[0-9]+(\.[0-9]+)?|toolchain go[0-9]+\.[0-9]+(\.[0-9]+)?)$`)

// onlyTheModule says what brings code from outside the module into the program: in go.mod
// anything but the plain module line and the versions of Go (require, replace, a module line in
// quotes or as a block, which go reads too, so that its imports would no longer begin with the
// path this check follows), and a go.work in dir or above it, where go looks for one. With
// neither, the program has the packages of the module and the standard library of the fixed
// image (scripts/go.sh) and nothing else.
func onlyTheModule(dir, module string) []string {
	var problems []string
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return []string{"go.mod: " + err.Error()}
	}
	named := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case line == "module "+module:
			named++
		case !goVersionLine.MatchString(line):
			problems = append(problems, "go.mod: "+line+" (only the module line, go and toolchain)")
		}
	}
	if named != 1 {
		problems = append(problems, "go.mod does not name the module "+module+" in the plain form, once")
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return append(problems, err.Error())
	}
	for at := absolute; ; at = filepath.Dir(at) {
		for _, name := range []string{"go.work", "go.work.sum"} {
			if _, err := os.Lstat(filepath.Join(at, name)); err == nil {
				relative, _ := filepath.Rel(absolute, filepath.Join(at, name))
				problems = append(problems, filepath.ToSlash(relative)+": a workspace brings in other modules")
			}
		}
		if filepath.Dir(at) == at {
			break
		}
	}
	return problems
}

// programPackages are the directories of the packages of the module that cmd/inventory-collector
// reaches through its imports, itself included, the root package of the module as ".", read
// from the sources (every file but tests, whatever its build constraints and wherever it lies:
// below internal/tools, internal/testhost or testdata as anywhere else; more rather than fewer).
func programPackages(dir, module string) ([]string, error) {
	seen := map[string]bool{"cmd/inventory-collector": true}
	queue := []string{"cmd/inventory-collector"}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		entries, err := os.ReadDir(filepath.Join(dir, filepath.FromSlash(pkg)))
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, filepath.FromSlash(pkg), name), nil, parser.ImportsOnly)
			if err != nil {
				return nil, err
			}
			for _, spec := range file.Imports {
				path, _ := strconv.Unquote(spec.Path.Value)
				imported, ok := strings.CutPrefix(path, module+"/")
				if path == module {
					imported, ok = ".", true
				}
				if ok && !seen[imported] {
					seen[imported] = true
					queue = append(queue, imported)
				}
			}
		}
	}
	packages := make([]string, 0, len(seen))
	for pkg := range seen {
		packages = append(packages, pkg)
	}
	sort.Strings(packages)
	return packages, nil
}

// checkModule checks that go.mod and no go.work bring nothing from outside the module, and
// every source file (but tests) of every package the program reaches from
// cmd/inventory-collector, wherever it lies, and that none of these packages holds code of
// another language. Nothing is left out by its directory: a package the program does not
// reach is not part of it (the tool of the release, a program of its own; the test host), and
// one it reaches is read. It says what it found and how many files it read.
func checkModule(dir, module string) ([]string, int, error) {
	problems := onlyTheModule(dir, module)
	packages, err := programPackages(dir, module)
	if err != nil {
		return nil, 0, err
	}
	checked := 0
	for _, pkg := range packages {
		entries, err := os.ReadDir(filepath.Join(dir, filepath.FromSlash(pkg)))
		if err != nil {
			return nil, 0, err
		}
		for _, entry := range entries {
			name := entry.Name()
			relative := filepath.ToSlash(filepath.Join(pkg, name))
			if entry.IsDir() {
				continue
			}
			if foreignCode.MatchString(name) {
				problems = append(problems, relative+": code in another language")
				continue
			}
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			source, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(relative)))
			if err != nil {
				return nil, 0, err
			}
			checked++
			problems = append(problems, boundaryViolations(module, relative, source)...)
		}
	}
	return problems, checked, nil
}

// What the collector cannot do is not a matter of configuration: the code for it does not
// exist. This test reads every package that goes into the program as syntax trees and fails
// if a package or a name appears where it has no business.
func TestTheProgramHasNoCodeForWhatItMustNotDo(t *testing.T) {
	problems, checked, err := checkModule(moduleDir, modulePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range problems {
		t.Error(problem)
	}
	if checked < 15 {
		t.Fatalf("only %d source files were checked", checked)
	}
}

// What the go tool links into the program, for both architectures of a release and without
// cgo as the build does: no package of the standard library that starts another program or
// listens on its own, nothing of cgo, and nothing from outside the module. This holds whatever
// way a package came in.
func TestTheProgramLinksNoPackageThatStartsAProgram(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		goTool = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	refused := []string{"os/exec", "net/http/cgi", "net/http/httptest", "go/build", "go/importer", "plugin", "runtime/cgo", "net/rpc", "os/user", "os/signal"}
	for _, arch := range []string{"amd64", "arm64"} {
		command := exec.Command(goTool, "list", "-deps", "-f", "{{if not .Standard}}module:{{end}}{{.ImportPath}}", "./cmd/inventory-collector")
		command.Dir = moduleDir
		command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("go list (%s): %v\n%s", arch, err, output)
		}
		packages := strings.Fields(string(output))
		if len(packages) < 50 {
			t.Fatalf("go list (%s) names only %d packages", arch, len(packages))
		}
		for _, pkg := range packages {
			if path, ok := strings.CutPrefix(pkg, "module:"); ok {
				if path != modulePath && !strings.HasPrefix(path, modulePath+"/") {
					t.Errorf("%s: the program links %s, from outside the module", arch, path)
				}
				continue
			}
			if contains(refused, pkg) {
				t.Errorf("%s: the program links %s", arch, pkg)
			}
		}
	}
}

func TestCheckedRootBoundaries(t *testing.T) {
	const root = "internal/fsaccess/root_linux.go"
	const dir = "internal/fsaccess/dir.go"
	for _, tc := range []struct{ name, file, body, violation string }{
		{"anchor", dir, `func f(r *Root) { r.anchor.Create("x") }`, "forbidden selector Create"},
		{"node", "internal/fsaccess/mounts_linux.go", `func f(n *node) { n.dir.Remove("x") }`, "forbidden selector Remove"},
		{"alias", root, "type R = os.Root", "aliases os.Root"},
		{"alias-use", dir, `func f(r *R) { r.Create("x") }`, "forbidden selector Create"},
		{"embedding", root, "type wrapped struct{ *os.Root }", "embeds os.Root"},
		{"promoted", dir, `func f(w wrapped) { w.Create("x") }`, "forbidden selector Create"},
		{"parameter", dir, `func f(c interface{ Remove(string) error }) { c.Remove("x") }`, "forbidden method Remove"},
		{"conversion", root, "type remover interface{ Remove(string) error }\nfunc f(r *os.Root) { var c remover = r; _ = c }", "forbidden method Remove"},
		{"subdirectory", "internal/fsaccess/helper/foo.go", `func f(n *node) { n.dir.Remove("x") }`, "forbidden selector Remove"},
		{"text template", root, "import \"text/template\"", "imports text/template"},
		{"html template", root, "import \"html/template\"", "imports html/template"},
		{"reflection", root, "import \"reflect\"\n" + `func f(r *os.Root) { reflect.ValueOf(r).MethodByName("Create") }`, "imports reflect"},
	} {
		t.Run("F4b_"+tc.name, func(t *testing.T) {
			source := []byte("package fsaccess\nimport \"os\"\n" + tc.body)
			got := boundaryViolations(modulePath, tc.file, source)
			if !strings.Contains(strings.Join(got, "\n"), tc.violation) {
				t.Fatalf("want %q, got %v", tc.violation, got)
			}
		})
	}
	for _, name := range []string{"os.OpenRoot", "os.Root", "syscall.Fstatfs", "syscall.Statfs_t", "syscall.EMFILE", "syscall.ENFILE"} {
		pkg, _, _ := strings.Cut(name, ".")
		source := []byte("package x\nimport \"" + pkg + "\"\nvar _ " + name)
		if name != "syscall.Statfs_t" && name != "os.Root" {
			source = []byte("package x\nimport \"" + pkg + "\"\nvar _ = " + name)
		}
		for _, file := range []string{root, "internal/fsaccess/dir.go", "internal/fsaccess/mounts_linux.go", "internal/fsaccess/fsaccess.go", "internal/fsaccess/discovery.go", "internal/fsaccess/admin.go", "internal/x/x.go"} {
			if ok := len(boundaryViolations(modulePath, file, source)) == 0; ok != (file == root) {
				t.Errorf("%s in %s: allowed=%v", name, file, ok)
			}
		}
	}
	for _, name := range strings.Fields("Create OpenFile WriteFile Remove RemoveAll Rename Mkdir MkdirAll Symlink Link Chmod Chown Lchown Chtimes Truncate Write WriteAt WriteString FS ReadFile") {
		for _, receiver := range []string{"r", "(*os.Root)", "(*os.File)"} {
			source := "package x\nimport \"os\"\nvar r *os.Root\nvar _ = " + receiver + "." + name
			if len(boundaryViolations(modulePath, root, []byte(source))) == 0 {
				t.Errorf("missed %s.%s", receiver, name)
			}
		}
	}
	for _, name := range []string{
		"unsafe.Pointer", "syscall.Syscall", "syscall.Syscall6", "syscall.RawSyscall", "syscall.RawSyscall6",
		"syscall.Openat", "syscall.Open", "syscall.Close", "syscall.Statfs", "os.NewFile", "os.OpenInRoot", "os.DirFS",
	} {
		pkg, _, _ := strings.Cut(name, ".")
		if len(boundaryViolations(modulePath, root, []byte("package x\nimport \""+pkg+"\"\nvar _ = "+name))) == 0 {
			t.Errorf("%s allowed in checked root", name)
		}
	}
}

// Every way to start another program from Go that the check knows of is found, also when it
// hides behind another name, a line break or a value; what the program uses of syscall passes.
func TestTheCheckFindsEveryWayToStartAProgram(t *testing.T) {
	cases := map[string]string{
		"os/exec":                     "package x\nimport \"os/exec\"\nfunc f() { _ = exec.Command(\"/bin/sh\").Run() }\n",
		"os/exec under a name":        "package x\nimport run \"os/exec\"\nfunc f() { _ = run.Command(\"/bin/sh\").Run() }\n",
		"os.StartProcess":             "package x\nimport \"os\"\nfunc f() { _, _ = os.StartProcess(\"/bin/sh\", nil, nil) }\n",
		"os.StartProcess on two rows": "package x\nimport \"os\"\nfunc f() {\n\t_, _ = os.\n\t\tStartProcess(\"/bin/sh\", nil, nil)\n}\n",
		"os.StartProcess as a value":  "package x\nimport \"os\"\nvar start = os.StartProcess\n",
		"syscall.Exec":                "package x\nimport \"syscall\"\nfunc f() { _ = syscall.Exec(\"/bin/sh\", nil, nil) }\n",
		"syscall.ForkExec":            "package x\nimport \"syscall\"\nfunc f() { _, _ = syscall.ForkExec(\"/bin/sh\", nil, nil) }\n",
		"syscall.StartProcess":        "package x\nimport \"syscall\"\nfunc f() { _, _, _ = syscall.StartProcess(\"/bin/sh\", nil, nil) }\n",
		"a raw system call":           "package x\nimport \"syscall\"\nfunc f() { syscall.Syscall(59, 0, 0, 0) }\n",
		"RawSyscall6":                 "package x\nimport \"syscall\"\nfunc f() { syscall.RawSyscall6(322, 0, 0, 0, 0, 0, 0) }\n",
		"the number of execve":        "package x\nimport \"syscall\"\nvar n = syscall.SYS_EXECVE\n",
		"syscall under a name":        "package x\nimport s \"syscall\"\nfunc f() { _, _ = s.ForkExec(\"/bin/sh\", nil, nil) }\n",
		"syscall as dot import":       "package x\nimport . \"syscall\"\nfunc f() { _ = Exec(\"/bin/sh\", nil, nil) }\n",
		"os under a name":             "package x\nimport o \"os\"\nfunc f() { _, _ = o.StartProcess(\"/bin/sh\", nil, nil) }\n",
		"go:linkname":                 "package x\nimport _ \"unsafe\"\n//go:linkname forkExec syscall.forkExec\nfunc forkExec()\n",
		"cgo":                         "package x\n// #include <stdlib.h>\nimport \"C\"\nfunc f() { C.system(nil) }\n",
		"a module of another":         "package x\nimport \"golang.org/x/sys/unix\"\nfunc f() { _ = unix.Exec(\"/bin/sh\", nil, nil) }\n",
		"plugin":                      "package x\nimport \"plugin\"\nfunc f() { _, _ = plugin.Open(\"x.so\") }\n",
		"net/http/cgi":                "package x\nimport \"net/http/cgi\"\nvar h = &cgi.Handler{Path: \"/bin/sh\"}\n",
		"go/build":                    "package x\nimport \"go/build\"\nvar c = build.Default\n",
		"a port by httptest":          "package x\nimport \"net/http/httptest\"\nfunc f() { _ = httptest.NewServer(nil) }\n",
		"a name not on the list":      "package x\nimport \"syscall\"\nfunc f() { _ = syscall.Kill(1, syscall.SIGTERM) }\n",
		"syscall.Exec in a value":     "package x\nimport \"syscall\"\nvar run = syscall.Exec\n",
		"os.Readlink outside":         "package x\nimport \"os\"\nfunc f() { _, _ = os.Readlink(\"/x\") }\n",
		"os.OpenRoot":                 "package x\nimport \"os\"\nfunc f() { root, _ := os.OpenRoot(\"/\"); _, _ = root.Open(\"etc/shadow\") }\n",
		"os.OpenInRoot":               "package x\nimport \"os\"\nfunc f() { _, _ = os.OpenInRoot(\"/\", \"etc/shadow\") }\n",
		"syscall.Open and os.NewFile": "package x\nimport (\n\t\"os\"\n\t\"syscall\"\n)\nfunc f() { fd, _ := syscall.Open(\"/etc/shadow\", syscall.O_RDONLY, 0); _ = os.NewFile(uintptr(fd), \"x\") }\n",
		"syscall.Openat outside":      "package x\nimport \"syscall\"\nfunc f(dir int) { _, _ = syscall.Openat(dir, \"shadow\", syscall.O_RDONLY, 0) }\n",
		"os.UserHomeDir":              "package x\nimport \"os\"\nfunc f() { _, _ = os.UserHomeDir() }\n",
		"os.TempDir":                  "package x\nimport \"os\"\nvar dir = os.TempDir()\n",
	}
	for name, source := range cases {
		if problems := boundaryViolations(modulePath, "internal/x/x.go", []byte(source)); len(problems) == 0 {
			t.Errorf("%s: not found", name)
		}
	}
	allowed := "package x\nimport \"syscall\"\nvar flags = syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC\n"
	if problems := boundaryViolations(modulePath, "internal/x/x.go", []byte(allowed)); len(problems) != 0 {
		t.Errorf("what the program uses: %v", problems)
	}
	guarded := "package x\nimport (\n\t\"os\"\n\t\"syscall\"\n)\nfunc f() { fd, _ := syscall.Open(\"/\", syscall.O_RDONLY, 0); _ = os.NewFile(uintptr(fd), \"/\"); _ = syscall.Close(fd) }\n"
	if problems := boundaryViolations(modulePath, "internal/fsaccess/dir.go", []byte(guarded)); len(problems) != 0 {
		t.Errorf("the file behind the guard: %v", problems)
	}
}

// A package the program imports is checked wherever it lies, and nothing comes into the
// program from outside the module. The probes: os/exec in a package below
// internal/tools, in internal/testhost and below testdata, each imported by the program;
// net/http/cgi, which starts its handler through os/exec; os.StartProcess split over two
// rows. Then the root package of the module, another module by require and replace or by
// go.work, the module line in another form, and code of another language. Each makes the
// check red; a clean probe and the tool of the release, a program nothing imports, do not.
func TestEveryPackageOfTheProgramIsChecked(t *testing.T) {
	probe := func(t *testing.T, files map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		if _, ok := files["go.mod"]; !ok {
			files["go.mod"] = "module example.com/probe\n\ngo 1.27\n\ntoolchain go1.27.5\n"
		}
		files["cmd/inventory-collector/main.go"] = "package main\nimport _ \"example.com/probe/internal/app\"\nfunc main() {}\n"
		files["internal/tools/release/main.go"] = "package main\nimport \"os/exec\"\nfunc main() { _ = exec.Command(\"x\") }\n"
		if _, ok := files["internal/testhost/testhost.go"]; !ok {
			files["internal/testhost/testhost.go"] = "package testhost\nimport \"os\"\nfunc Read() { _, _ = os.ReadFile(\"x\") }\n"
		}
		if _, ok := files["internal/app/app.go"]; !ok {
			files["internal/app/app.go"] = "package app\n"
		}
		for name, content := range files {
			path := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		problems, _, err := checkModule(dir, "example.com/probe")
		if err != nil {
			t.Fatal(err)
		}
		for _, problem := range problems {
			if strings.HasPrefix(problem, "internal/tools/release/main.go") || strings.HasPrefix(problem, "internal/testhost") && !strings.Contains(files["internal/app/app.go"], "testhost") {
				t.Errorf("a package the program does not reach was checked: %s", problem)
			}
		}
		return strings.Join(problems, "\n")
	}
	shell := "import \"os/exec\"\nfunc init() { _ = exec.Command(\"/bin/sh\").Run() }\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"os/exec below internal/tools": {map[string]string{
			"internal/app/app.go":           "package app\nimport _ \"example.com/probe/internal/tools/shell\"\n",
			"internal/tools/shell/shell.go": "package shell\n" + shell,
		}, "internal/tools/shell/shell.go imports os/exec"},
		"os/exec in internal/testhost": {map[string]string{
			"internal/app/app.go":           "package app\nimport \"example.com/probe/internal/testhost\"\nfunc init() { testhost.Read() }\n",
			"internal/testhost/testhost.go": "package testhost\n" + shell + "func Read() {}\n",
		}, "internal/testhost/testhost.go imports os/exec"},
		"os/exec below testdata": {map[string]string{
			"internal/app/app.go":       "package app\nimport _ \"example.com/probe/testdata/shell\"\n",
			"testdata/shell/shell.go":   "package shell\n" + shell,
			"testdata/lockfiles/x.json": "{}\n",
		}, "testdata/shell/shell.go imports os/exec"},
		"net/http/cgi": {map[string]string{
			"internal/app/app.go": "package app\nimport \"net/http/cgi\"\nvar handler = &cgi.Handler{Path: \"/bin/sh\"}\n",
		}, "internal/app/app.go imports net/http/cgi"},
		"os.StartProcess on two rows": {map[string]string{
			"internal/app/app.go": "package app\nimport \"os\"\nfunc init() {\n\t_, _ = os.\n\t\tStartProcess(\"/bin/sh\", nil, nil)\n}\n",
		}, "internal/app/app.go uses os.StartProcess"},
		"the root package of the module": {map[string]string{
			"internal/app/app.go":                   "package app\nimport _ \"example.com/probe\"\n",
			"probe.go":                              "package probe\nimport _ \"example.com/probe/internal/tools/release/shell\"\n",
			"internal/tools/release/shell/shell.go": "package shell\n" + shell,
		}, "internal/tools/release/shell/shell.go imports os/exec"},
		"another module by require and replace": {map[string]string{
			"go.mod":              "module example.com/probe\n\ngo 1.27\n\nrequire example.com/shell v0.0.0\n\nreplace example.com/shell => ./shell\n",
			"internal/app/app.go": "package app\nimport _ \"example.com/shell\"\n",
			"shell/go.mod":        "module example.com/shell\n\ngo 1.27\n",
			"shell/shell.go":      "package shell\n" + shell,
		}, "go.mod: replace example.com/shell => ./shell"},
		"another module by go.work": {map[string]string{
			"go.work":             "go 1.27\n\nuse (\n\t.\n\t./shell\n)\n",
			"internal/app/app.go": "package app\nimport _ \"example.com/shell\"\n",
			"shell/go.mod":        "module example.com/shell\n\ngo 1.27\n",
			"shell/shell.go":      "package shell\n" + shell,
		}, "go.work: a workspace brings in other modules"},
		"the module line in quotes": {map[string]string{
			"go.mod": "module \"example.com/probe\"\n\ngo 1.27\n",
		}, "go.mod does not name the module example.com/probe in the plain form"},
		"code of another language": {map[string]string{
			"internal/app/app.go":       "package app\n",
			"internal/app/exec_amd64.s": "TEXT ·run(SB),0,$0\n",
		}, "internal/app/exec_amd64.s: code in another language"},
	} {
		if problems := probe(t, c.files); !strings.Contains(problems, c.want) {
			t.Errorf("%s: %s", name, problems)
		}
	}
	if problems := probe(t, map[string]string{}); problems != "" {
		t.Errorf("a clean probe: %s", problems)
	}
}

// Reader packages are checked even before the executable imports them.
// These exact adapter files implement the capabilities, never family code.
// *_test.go is excluded because fixtures create files and inject failures.
var readerAdapters = map[string]string{
	"budget.go":            "clock and shared counter",
	"registry.go":          "sole root constructor and cancellation",
	"view.go":              "metered file system access",
	"inventory.go":         "output accounting",
	"slots.go":             "static imports of all families",
	"ownership.go":         "batched package ownership across families",
	"contract/contract.go": "typed interfaces, identity policy and BOM aliases",
}

var readerImports = map[string][]string{
	"*": {
		"bufio", "bytes", "cmp", "encoding/binary", "encoding/hex", "encoding/json", "encoding/xml",
		"errors", "fmt", "hash", "hash/crc32", "io", "math", "math/bits", "path", "regexp",
		"slices", "sort", "strconv", "strings", "time", "unicode", "unicode/utf8",
		modulePath + "/internal/readers/contract", modulePath + "/internal/identity", modulePath + "/internal/fsaccess",
	},
	"typo3":       {modulePath + "/internal/readers/cmscommon"},
	"drupal":      {modulePath + "/internal/readers/cmscommon"},
	"magento":     {modulePath + "/internal/readers/cmscommon"},
	"joomla":      {modulePath + "/internal/readers/cmscommon"},
	"shopware5":   {modulePath + "/internal/readers/cmscommon"},
	"firstspirit": {modulePath + "/internal/readers/cmscommon", modulePath + "/internal/readers/java"},
	"wordpress":   {modulePath + "/internal/readers/cmscommon"},
	"shopware":    {modulePath + "/internal/readers/cmscommon"},
	"java":        {"archive/zip"},
	"apk":         {"archive/tar", "compress/gzip"},
	"apt":         {"compress/gzip", "compress/bzip2"},
	"cargo":       {"compress/zlib", "debug/elf"},
	"gobin":       {"debug/buildinfo"},
	"tools": {
		"debug/buildinfo", "net/url", modulePath + "/internal/readers/jslock", modulePath + "/internal/readers/pypi",
		modulePath + "/internal/readers/gobin", modulePath + "/internal/readers/cargo",
	},
	"programs": {
		"crypto/sha256", "debug/buildinfo", "compress/zlib",
		modulePath + "/internal/readers/gobin", modulePath + "/internal/readers/cargo",
	},
	"rpm/reader": {
		modulePath + "/internal/readers/rpm/sqlite", modulePath + "/internal/readers/rpm/header",
		modulePath + "/internal/readers/rpm/bdb",
	},
}

// Only data types and known errors from fsaccess. Even an alias, method
// expression or function value must not smuggle in a constructor.
var readerSelectors = map[string][]string{
	modulePath + "/internal/fsaccess": {
		"Info", "Truncated", "ErrTooLarge", "ErrDenied", "ErrNotRegular", "ErrUnreadable",
		"ErrMountSkipped", "ErrMountChanged", "ErrWrongRoot", "ErrChanged", "ErrHardlink", "IsLockfileName",
	},
	modulePath + "/internal/identity": {
		"Host", "SlotKey", "InstanceKey", "LocalKey", "ImageKey", "PackageKey", "Origin", "Unknown",
		"Sensitive", "Verified", "PersonDirectory", "SystemDirectory", "Kind", "Program", "Application",
		"Mount", "Process", "Service", "Image", "LocalName", "Package", "Evidence", "PublicPackage",
	},
	modulePath + "/internal/readers/contract": {
		"Spec", "Input", "Result", "File", "View", "Meter", "Reader", "Component", "Property", "Hash", "Ownership",
		"Source", "UnprovenComponent", "ErrNotExist", "ErrMasked", "ErrUnreadable", "ErrDenied", "ErrTooLarge", "ErrBudget",
		"ApplicationSlot", "LockfilePattern", "Application", "Program", "ReadAll", "Limits", "ChecksumMeter", "ChecksumRemaining",
	},
	"time": {
		"Time", "Duration", "UTC", "Date", "ParseInLocation", "Unix",
		"Nanosecond", "Microsecond", "Millisecond", "Second", "Minute", "Hour",
		"Layout", "ANSIC", "UnixDate", "RubyDate", "RFC822", "RFC822Z", "RFC850", "RFC1123", "RFC1123Z",
		"RFC3339", "RFC3339Nano", "Kitchen", "Stamp", "StampMilli", "StampMicro", "StampNano", "DateTime", "DateOnly", "TimeOnly",
		"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December",
		"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
	},
	"archive/zip":     {"NewReader", "Reader", "File", "FileHeader", "Store", "Deflate", "ErrFormat", "ErrChecksum"},
	"debug/buildinfo": {"Read", "BuildInfo"},
	"debug/elf":       {"NewFile", "File", "Section", "SHT_PROGBITS", "SHF_COMPRESSED"},
}

// Local coverage data belongs only to the family that produces it.
var readerContractTypes = map[string][]string{
	"tools": {"ToolResult"},
	"java":  {"JavaTree", "JavaTrees"},
}

func readerViolations(relative string, source []byte, shared ...map[string]bool) []string {
	family, _, _ := strings.Cut(relative, "/")
	if strings.HasPrefix(relative, "rpm/reader/") {
		family = "rpm/reader"
	}
	f, err := parser.ParseFile(token.NewFileSet(), relative, source, 0)
	if err != nil {
		return []string{relative + ": cannot parse reader"}
	}
	var problems []string
	imports := map[string]string{}
	for _, spec := range f.Imports {
		p, _ := strconv.Unquote(spec.Path.Value)
		if !contains(readerImports["*"], p) && !contains(readerImports[family], p) {
			problems = append(problems, relative+" imports "+p+": check readerImports in app/boundaries_test.go")
		}
		name := p[strings.LastIndex(p, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
			if name == "." || name == "_" {
				problems = append(problems, relative+": use named reader imports only")
			}
		}
		imports[name] = p
	}
	report := func(problem string) { problems = append(problems, relative+": "+problem) }
	qualified := func(e ast.Expr) string {
		s, ok := e.(*ast.SelectorExpr)
		if !ok {
			return ""
		}
		id, ok := s.X.(*ast.Ident)
		if !ok || id.Obj != nil {
			return ""
		}
		return imports[id.Name] + "." + s.Sel.Name
	}
	globals := map[string]bool{}
	if len(shared) > 0 {
		globals = shared[0]
	}
	for _, decl := range f.Decls {
		d, ok := decl.(*ast.GenDecl)
		if !ok || d.Tok != token.VAR {
			continue
		}
		for _, spec := range d.Specs {
			v := spec.(*ast.ValueSpec)
			for _, name := range v.Names {
				globals[name.Name] = true
			}
			if len(v.Values) == 1 && len(v.Names) == 1 {
				if call, ok := v.Values[0].(*ast.CallExpr); ok && len(call.Args) == 1 {
					p := qualified(call.Fun)
					lit, ok := call.Args[0].(*ast.BasicLit)
					if (p == "errors.New" || p == "regexp.MustCompile") && ok && lit.Kind == token.STRING {
						continue
					}
				}
			}
			report("mutable package state")
		}
	}
	checkWrite := func(e ast.Expr) {
		ast.Inspect(e, func(node ast.Node) bool {
			if id, ok := node.(*ast.Ident); ok && globals[id.Name] && (id.Obj == nil || f.Scope.Lookup(id.Name) == id.Obj) {
				report("assignment to package state")
			}
			return true
		})
	}
	allowedTime := map[ast.Expr]bool{}
	ast.Inspect(f, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.GoStmt:
			report("reader work must stay inside the adapter's panic and deadline boundary")
		case *ast.FuncDecl:
			if n.Name.Name == "init" {
				report("init")
			}
		case *ast.Ident:
			if n.Name == "print" || n.Name == "println" {
				report("printing")
			}
		case *ast.AssignStmt:
			for _, e := range n.Lhs {
				checkWrite(e)
			}
		case *ast.IncDecStmt:
			checkWrite(n.X)
		case *ast.RangeStmt:
			if n.Tok == token.ASSIGN {
				for _, e := range []ast.Expr{n.Key, n.Value} {
					if e != nil {
						checkWrite(e)
					}
				}
			}
		case *ast.CallExpr:
			switch qualified(n.Fun) {
			case "time.Date", "time.ParseInLocation":
				if len(n.Args) > 0 && qualified(n.Args[len(n.Args)-1]) == "time.UTC" {
					allowedTime[n.Fun] = true
				}
			}
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "UTC" {
				if call, ok := sel.X.(*ast.CallExpr); ok && qualified(call.Fun) == "time.Unix" {
					allowedTime[call.Fun] = true
				}
			}
		case *ast.SelectorExpr:
			switch n.Sel.Name {
			case "Local":
				if obj, ok := n.X.(*ast.SelectorExpr); !ok || obj.Sel.Name != "Names" {
					report("forbidden local time")
				}
			case "In", "ReadFrom":
				report("forbidden method " + n.Sel.Name)
			}
			ident, ok := n.X.(*ast.Ident)
			if !ok || ident.Obj != nil {
				return true
			}
			p := imports[ident.Name]
			switch qualified(n) {
			case "time.Date", "time.ParseInLocation", "time.Unix":
				if !allowedTime[n] {
					report("time must use UTC")
				}
			case "io.ReadAll", "io.Copy", "io.CopyN", "io.CopyBuffer":
				report("use contract.ReadAll or metered streaming")
			}
			if p == "fmt" && strings.HasPrefix(n.Sel.Name, "Print") {
				report("printing")
			}
			// The resource projection checks the family before charging
			// the lease. Keep the normal reader checks on this adapter.
			if relative == "observe_linux.go" && p == modulePath+"/internal/fsaccess" &&
				(n.Sel.Name == "Policy" || n.Sel.Name == "Disks") {
				break
			}
			if p == modulePath+"/internal/readers/contract" && contains(readerContractTypes[family], n.Sel.Name) {
				break
			}
			if allowed, limited := readerSelectors[p]; limited && !contains(allowed, n.Sel.Name) {
				problems = append(problems, relative+" uses "+p+"."+n.Sel.Name+": check readerSelectors in app/boundaries_test.go")
			}
		}
		return true
	})
	return problems
}

func checkReaders(dir string) ([]string, error) {
	var problems []string
	sources := map[string][]byte{}
	globals := map[string]map[string]bool{}
	err := filepath.Walk(dir, func(file string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(dir, file)
		if err != nil {
			return err
		}
		name = filepath.ToSlash(name)
		if info.IsDir() || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		if foreignCode.MatchString(name) || info.Mode()&os.ModeSymlink != 0 {
			problems = append(problems, name+": reader source must be a regular Go file")
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		src, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		problems = append(problems, boundaryViolations(modulePath, "internal/readers/"+name, src)...)
		if readerAdapters[name] == "" {
			sources[name] = src
			pkg := filepath.Dir(name)
			if globals[pkg] == nil {
				globals[pkg] = map[string]bool{}
			}
			if f, err := parser.ParseFile(token.NewFileSet(), name, src, 0); err == nil {
				for id, obj := range f.Scope.Objects {
					if obj.Kind == ast.Var {
						globals[pkg][id] = true
					}
				}
			}
		}
		return nil
	})
	for name, src := range sources {
		problems = append(problems, readerViolations(name, src, globals[filepath.Dir(name)])...)
	}
	return problems, err
}

func TestReaderBoundaries(t *testing.T) {
	projection := []byte("package readers\nimport f \"" + modulePath + "/internal/fsaccess\"\nfunc test() { _ = f.Policy{}; _ = f.Disks{} }")
	if len(readerViolations("observe_linux.go", projection)) != 0 ||
		len(readerViolations("ports/observe_linux.go", projection)) != 2 {
		t.Fatal("only the metered disk adapter may use the disk projection")
	}
	problems, err := checkReaders(filepath.Join(moduleDir, "internal/readers"))
	if err != nil || len(problems) != 0 {
		t.Fatalf("reader boundary: %v %v", err, problems)
	}
	for _, probe := range []struct{ pkg, use string }{
		{"os", "Open"}, {"os/user", "Current"}, {"path/filepath", "Walk"}, {"syscall", "Open"},
		{"net", "Dial"}, {"time", "Now"}, {"archive/zip", "OpenReader"}, {"debug/buildinfo", "ReadFile"},
		{modulePath + "/internal/fsaccess", "NewHost"}, {modulePath + "/internal/fsaccess", "NewContainer"},
		{modulePath + "/internal/fsaccess", "ReadProc"}, {modulePath + "/internal/fsaccess", "OS{}"},
		{modulePath + "/internal/fsaccess", "Policy{}"}, {modulePath + "/internal/fsaccess", "Root{}"},
		{modulePath + "/internal/identity", "New"}, {modulePath + "/internal/identity", "Policy{}"},
		{modulePath + "/internal/readers", "NewBudget"}, {modulePath + "/internal/readers", "Budget{}"},
		{modulePath + "/internal/readers/contract", "NewCounter"},
	} {
		src := "package x\nimport alias " + strconv.Quote(probe.pkg) + "\nvar x = alias." + probe.use
		if len(readerViolations("java/x.go", []byte(src))) == 0 {
			t.Errorf("missed %s", src)
		}
	}
	dir := t.TempDir()
	nested := filepath.Join(dir, "future", "nested")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "file.go"), []byte("package future\nimport \"os\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if problems, err := checkReaders(dir); err != nil || !strings.Contains(strings.Join(problems, " "), "future/nested/file.go imports os") {
		t.Fatalf("unregistered reader not checked: %v %v", problems, err)
	}
}

func TestProbeArguments(t *testing.T) {
	for _, call := range []string{"Socket(syscall.AF_INET6, syscall.SOCK_STREAM, 0)", "Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)", "Socket(syscall.AF_INET, syscall.SOCK_STREAM, 1)", "Socket", `Connect(2, &syscall.SockaddrUnix{Name: "/run/systemd/journal/stdout"})`, `Connect(1, &syscall.SockaddrUnix{Name: "/run/private"})`, `Access("/tmp",2)`, `Access("/dev/hugepages",4)`, "Close(1)"} {
		src := []byte("package x\nimport \"syscall\"\nvar _=syscall." + call)
		if len(boundaryViolations(modulePath, "internal/discover/selfcheck_linux.go", src)) == 0 {
			t.Error(call)
		}
	}
}

func TestSetupBoundary(t *testing.T) {
	for _, path := range []string{"internal/discover/output.go", "internal/app/run.go", "internal/app/session.go"} {
		if len(boundaryViolations("example", path, []byte("package probe\nimport _ \"example/internal/setup\""))) == 0 {
			t.Fatal("setup reachable from", path)
		}
	}
	if len(boundaryViolations("example", "internal/setup/setup.go", []byte("package probe\nfunc f(){ dir.RemoveAll(name) }"))) == 0 {
		t.Fatal("unrestricted setup removal")
	}
}
