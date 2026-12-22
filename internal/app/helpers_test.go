package app

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

var fixedNow = time.Date(2026, 12, 10, 3, 12, 0, 0, time.UTC)

// testBoot: the start of the test host, given to the minute as 2025-12-10T01:32:00Z.
var testBoot = time.Date(2025, 12, 10, 1, 32, 17, 0, time.UTC)

// recordingFS is the interface for file access the bait test asks for: it
// passes everything to the real file system and writes down every path.
type recordingFS struct {
	inner fsaccess.OS
	mu    sync.Mutex
	open  []string
	list  []string
}

func (r *recordingFS) Open(path string) (io.ReadCloser, error) {
	r.mu.Lock()
	r.open = append(r.open, path)
	r.mu.Unlock()
	return r.inner.Open(path)
}

func (r *recordingFS) Stat(path string) (fsaccess.Info, error) { return r.inner.Stat(path) }

func (r *recordingFS) Readlink(path string) (string, error) { return r.inner.Readlink(path) }

// OpenDirNoFollow records what is opened in the directory, as Open does.
func (r *recordingFS) OpenDirNoFollow(root, rel string) (fsaccess.Dir, error) {
	dir, err := r.inner.OpenDirNoFollow(root, rel)
	if err != nil {
		return nil, err
	}
	return &recordingDir{Dir: dir, owner: r}, nil
}

type recordingDir struct {
	fsaccess.Dir
	owner *recordingFS
}

func (d *recordingDir) OpenAt(name string) (io.ReadCloser, fsaccess.Info, error) {
	d.owner.mu.Lock()
	d.owner.open = append(d.owner.open, filepath.Join(d.Path(), name))
	d.owner.mu.Unlock()
	return d.Dir.OpenAt(name)
}

// Names records the directory as listed, as ReadDir does.
func (d *recordingDir) Names(max int) ([]string, int, error) {
	d.owner.mu.Lock()
	d.owner.list = append(d.owner.list, d.Path())
	d.owner.mu.Unlock()
	return d.Dir.Names(max)
}

func (r *recordingFS) ReadDir(path string) ([]string, error) {
	r.mu.Lock()
	r.list = append(r.list, path)
	r.mu.Unlock()
	return r.inner.ReadDir(path)
}

type invocation struct {
	env    Env
	stdout *bytes.Buffer
	stderr *bytes.Buffer
	files  *recordingFS
	sleeps *[]time.Duration
}

func newInvocation(host *testhost.Host, roots *x509.CertPool, args ...string) invocation {
	stdout, stderr, files := &bytes.Buffer{}, &bytes.Buffer{}, &recordingFS{}
	sleeps := &[]time.Duration{}
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	if len(args) > 0 && args[0] == "discover" {
		if dir, ok := host.Config["discovery_dir"].(string); ok {
			if _, err := os.Stat(filepath.Join(dir, "salt")); os.IsNotExist(err) {
				if err := os.WriteFile(filepath.Join(dir, "salt"), bytes.Repeat([]byte{1}, 32), 0600); err != nil {
					panic(err)
				}
			}
		}
	}
	return invocation{
		stdout: stdout, stderr: stderr, files: files, sleeps: sleeps,
		env: Env{
			Livepatch: func() ([]detect.Livepatch, string) { return nil, "unsupported" },
			Probe: func() discover.Proof {
				return discover.Proof{SafeOutput: true, Accounts: fsaccess.Accounts{UID: uid, GID: gid}}
			},
			Store: func(dir string, now time.Time) (discover.Store, error) {
				if dir == discover.Output {
					if path, ok := host.Config["discovery_dir"].(string); ok {
						dir = path
					}
				}
				return discover.Store{Dir: dir, Activation: strings.Repeat("a", 32), UID: uid, GID: gid, Now: now}, nil
			},
			SearchFiles: files,
			Args:        append(args, "--config", host.ConfigPath), Stdout: stdout, Stderr: stderr, Version: "0.1.0",
			Files: files, Now: func() time.Time { return fixedNow },
			Sleep: func(d time.Duration) { *sleeps = append(*sleeps, d) },
			UID:   1000, AdminUID: uint32(os.Getuid()), SystemRoot: host.Root, RootCAs: roots,
			// The files of a test host belong to whoever runs the test: a system account here.
			IsPerson: func(uid uint32) bool { return uid >= 1000 && uid != uint32(os.Getuid()) },
			Uptime:   func() (time.Duration, error) { return fixedNow.Sub(testBoot), nil },
		},
	}
}

type request struct {
	Path          string
	Authorization string
	ContentType   string
	UserAgent     string
	Body          []byte
	Envelope      map[string]any
}

// receiver imitates the ingest interface with TLS.
type receiver struct {
	t       testing.TB
	server  *httptest.Server
	mu      sync.Mutex
	got     []request
	respond func(number int, r request, w http.ResponseWriter)
}

func newReceiver(t testing.TB, respond func(number int, r request, w http.ResponseWriter)) *receiver {
	rec := &receiver{t: t, respond: respond}
	rec.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got := request{
			Path: r.Method + " " + r.URL.Path, Authorization: r.Header.Get("Authorization"),
			ContentType: r.Header.Get("Content-Type"), UserAgent: r.Header.Get("User-Agent"), Body: body,
		}
		_ = json.Unmarshal(body, &got.Envelope)
		rec.mu.Lock()
		rec.got = append(rec.got, got)
		number := len(rec.got)
		rec.mu.Unlock()
		if rec.respond == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		rec.respond(number, got, w)
	}))
	t.Cleanup(rec.server.Close)
	return rec
}

func (r *receiver) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(r.server.Certificate())
	return pool
}

func (r *receiver) requests() []request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]request(nil), r.got...)
}

func sequenceOf(t testing.TB, r request) int64 {
	t.Helper()
	value, ok := r.Envelope["sequence"].(float64)
	if !ok {
		t.Fatalf("request without sequence: %s", r.Body)
	}
	return int64(value)
}

func readState(t testing.TB, host *testhost.Host) (int64, string) {
	t.Helper()
	data, err := os.ReadFile(host.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	var value struct {
		Sequence      int64  `json:"sequence"`
		ContentSHA256 string `json:"content_sha256"`
	}
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	return value.Sequence, value.ContentSHA256
}

func assertNoMarker(t testing.TB, host *testhost.Host, what string, content []byte) {
	t.Helper()
	for _, marker := range host.Markers {
		if bytes.Contains(content, []byte(marker)) {
			t.Errorf("%s contains the marker %s", what, marker)
		}
	}
	// The markers are built from this prefix; nothing of that shape may get out.
	if strings.Contains(string(content), "BAIT-") {
		t.Errorf("%s contains a marker:\n%s", what, content)
	}
}

func assertNoBaitOpened(t testing.TB, host *testhost.Host, files *recordingFS) {
	t.Helper()
	bait := map[string]bool{}
	for _, path := range host.BaitPaths {
		bait[path] = true
	}
	for _, path := range files.open {
		if bait[path] {
			t.Errorf("bait file was opened: %s", path)
		}
		if fsaccess.DeniedName(path, false) {
			t.Errorf("a file with a forbidden name was opened: %s", path)
		}
	}
}

func jsonCompact(target *bytes.Buffer, source []byte) error {
	return json.Compact(target, source)
}

// withoutComments returns Go source without its line comments.
func withoutComments(source string) string {
	var code strings.Builder
	for _, line := range strings.Split(source, "\n") {
		if index := strings.Index(line, "//"); index >= 0 && !strings.Contains(line[:index], `"`) {
			line = line[:index]
		}
		code.WriteString(line + "\n")
	}
	return code.String()
}

func activate(env Env) int {
	if code := Run(env); code != exitOK {
		return code
	}
	env.Args = append([]string{"discover", "--retry-if-changed"}, env.Args[1:]...)
	return Run(env)
}
