package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	listGET     = "GET /containers/json"
	pair        = `"com.docker.compose.project":"cb","com.docker.compose.service":"web"`
	runtimePair = `"com.docker.compose.config-hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","com.docker.compose.container-number":"1"`
)

var (
	sha      = "sha256:" + strings.Repeat("a", 64)
	imageGET = "GET /images/" + sha + "/json"
)

func row(id, labels string) string {
	return fmt.Sprintf(`{"Id":"%s","Image":"demo:1","ImageID":"%s","Labels":{%s}}`, strings.Repeat(id, 64), sha, labels)
}

func list(rows ...string) string { return "[" + strings.Join(rows, ",") + "]" }

func img(labels string) string { return `{"Config":{"Labels":{` + labels + `}}}` }

type response struct {
	body     string
	status   int
	compress bool
}

func reply(body string) response { return response{body: body} }

func twice(first, image string) []response {
	return []response{reply(first), reply(image), reply(first)}
}

func fake(t *testing.T, replies []response) (*docker, func() []string) {
	t.Helper()
	path := t.TempDir() + "/d"
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var requests []string
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n := len(requests)
		requests = append(requests, r.Method+" "+r.RequestURI)
		mu.Unlock()
		if n >= len(replies) {
			w.WriteHeader(500)
			return
		}
		v := replies[n]
		if v.status != 0 {
			w.Header().Set("Location", "/version")
			w.WriteHeader(v.status)
		}
		if v.compress {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			io.WriteString(z, v.body)
			z.Close()
			return
		}
		io.WriteString(w, v.body)
	})}
	go server.Serve(l)
	t.Cleanup(func() { server.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", path)
	}}
	return &docker{ctx, tr, totalLimit, make(map[string]labels), homeSet{}}, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(requests)
	}
}

// Canonical re-encoding also rejects duplicate or unknown keys, case
// variants, explicit null, omitted required fields and trailing content.
func strict(data []byte) (snapshot, bool) {
	var s snapshot
	if len(data) > fileLimit || json.Unmarshal(data, &s) != nil {
		return s, false
	}
	b, _ := json.Marshal(s)
	stamp, err := time.Parse(time.RFC3339Nano, s.CollectedAt)
	if !bytes.Equal(b, data) || s.Version != 2 || !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(s.Generation) ||
		err != nil || stamp.UTC().Format(time.RFC3339Nano) != s.CollectedAt || s.Instances == nil || s.Count != len(s.Instances) {
		return s, false
	}
	if s.Status == "partial" {
		return s, s.StartedAt == "" && s.Count == 0 && slices.Contains([]string{"incomplete", "first_failed", "image_failed", "unconfirmed", "timeout", "invalid", "output_failed"}, s.Error)
	}
	started, err := time.Parse(time.RFC3339Nano, s.StartedAt)
	if err != nil || started.IsZero() || started.After(stamp) || started.UTC().Format(time.RFC3339Nano) != s.StartedAt ||
		s.Status != "complete" || s.Error != "" {
		return s, false
	}
	last := ""
	for _, c := range s.Instances {
		if !containerID.MatchString(c.ID) || c.ID <= last || !imageID.MatchString(c.ImageID) {
			return s, false
		}
		if c.ImageScope == "unnamed" {
			if c.Image != "" {
				return s, false
			}
		} else if c.ImageScope == "" || c.ImageScope != imageScope(c.Image, c.ImageID) {
			return s, false
		}
		last = c.ID
		i := c.Slot
		switch i.Kind {
		case "identity_unknown":
			if c.NameVerified || (i.Reason != "compose_oneoff" && i.Reason != "unproven") || i != (identity{Kind: i.Kind, Reason: i.Reason}) {
				return s, false
			}
		case "compose":
			if !project.MatchString(i.Project) || !service.MatchString(i.Role) || i != (identity{Kind: i.Kind, Project: i.Project, Role: i.Role}) {
				return s, false
			}
		case "application", "service", "database":
			if !c.NameVerified || i.Reason != "" || i.Project != "" || !service.MatchString(i.Role) || !uuid.MatchString(i.UUID) || !preview.MatchString(i.Preview) || i.Kind == "database" && i.Role != "database" {
				return s, false
			}
		default:
			return s, false
		}
	}
	return s, true
}

func execute(t *testing.T, d *docker, want bool) (snapshot, string) {
	t.Helper()
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	old, err := os.ReadFile("testdata/containers.v2.json")
	if err != nil || dir.WriteFile(filename, bytes.TrimSpace(old), 0640) != nil {
		t.Fatal("fixture")
	}
	code := run(dir, d)
	data, err := dir.ReadFile(filename)
	s, ok := strict(data)
	stat, e := dir.Lstat(filename)
	if err != nil || !ok || e != nil || stat.Mode() != 0640 || (code == "") != want || (s.Status == "complete") != want || s.Error != code || strings.HasPrefix(s.Generation, "0123456789abcdef01234567") {
		t.Fatalf("want complete=%v, got %q, valid=%v, count=%d", want, code, ok, s.Count)
	}
	return s, string(data) + code
}

func check(t *testing.T, replies []response, want bool, paths ...string) snapshot {
	t.Helper()
	d, requests := fake(t, replies)
	s, _ := execute(t, d, want)
	if got := requests(); !slices.Equal(got, paths) {
		t.Fatalf("requests %v, want %v", got, paths)
	}
	return s
}

func TestOnlyTwoRoutes(t *testing.T) {
	d, requests := fake(t, nil)
	for _, path := range []string{"/version", "/containers/json?all=1", "/containers/x/json", "/images/tag/json", "/images/" + sha + "/json?x", "/images/" + sha[:70] + "/json", "/images/../version/json", "/images/" + strings.ToUpper(sha) + "/json"} {
		if d.get(path, func(io.Reader) bool { return true }) || len(requests()) != 0 {
			t.Fatal("unapproved request")
		}
	}
	check(t, []response{{status: 302}}, false, listGET)
	check(t, []response{reply(list(row("1", ""))), {status: 307}}, false, listGET, imageGET)
}

func TestCopiesAndExample(t *testing.T) {
	web := row("1", pair+","+runtimePair)
	copy2 := row("2", pair+","+strings.Replace(runtimePair, `:"1"`, `:"2"`, 1))
	worker := row("3", strings.Replace(pair, "web", "worker", 1)+","+runtimePair)
	once := row("2", pair+`,"com.docker.compose.oneoff":"True"`)
	s := check(t, []response{reply(list(web, copy2, worker)), reply(img(pair)), reply(list(worker, web, copy2))}, true, listGET, imageGET, listGET)
	if s.Count != 3 || s.Instances[0].Slot != s.Instances[1].Slot || s.Instances[0].Slot.Role != "web" || s.Instances[2].Slot.Role != "worker" {
		t.Fatal("wrong slots")
	}
	s = check(t, twice(list(web, once), img(pair)), true, listGET, imageGET, listGET)
	example, err := os.ReadFile("testdata/containers.v2.json")
	golden, ok := strict(bytes.TrimSpace(example))
	if err != nil || !ok || !slices.Equal(s.Instances, golden.Instances) {
		t.Fatal("fixture mismatch")
	}
	for _, bad := range []string{`"count":3`, `"count":2,"count":2`, `"Count":2`, `"count":2,"extra":1`} {
		if _, ok := strict(bytes.Replace(bytes.TrimSpace(example), []byte(`"count":2`), []byte(bad), 1)); ok {
			t.Fatal("bad fixture accepted")
		}
	}
}

func TestSecondFetch(t *testing.T) {
	first := list(row("1", pair), row("2", pair))
	for _, r := range []response{{status: 500}, reply("["), reply("[]"), reply(list(row("1", pair))), reply(strings.Replace(first, "web", "worker", 1)), reply(strings.Replace(first, sha, "sha256:"+strings.Repeat("c", 64), 1))} {
		paths := []string{listGET, imageGET, listGET}
		if strings.Contains(r.body, "sha256:ccc") {
			paths = append(paths, "GET /images/sha256:"+strings.Repeat("c", 64)+"/json")
		}
		check(t, []response{reply(first), reply(img("")), r, reply(img(""))}, false, paths...)
	}
	check(t, []response{reply("[]"), reply("[]")}, true, listGET, listGET)
	check(t, []response{reply("[]"), {status: 500}}, false, listGET, listGET)
}
