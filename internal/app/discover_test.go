package app

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

// discoveryHost is the imitated server with applications the configuration does
// not name: a deployment with a link "current", an npm project with its
// dependencies, a site whose document root only the web server names, a
// service whose working directory only its unit names, and one the
// administrator excludes. Around them bait, also inside the files the discovery
// does read (the site of the web server, the unit).
type discoveryHost struct {
	*testhost.Host
	dir string
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func lockfile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(testhost.Testdata("lockfiles", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func buildDiscoveryHost(t *testing.T) *discoveryHost {
	t.Helper()
	return buildDiscoveryHostAt(t, "https://ingest.example.test")
}

func buildDiscoveryHostAt(t *testing.T, platformURL string) *discoveryHost {
	t.Helper()
	host := testhost.Build(t, platformURL)
	root := host.Root
	at := func(path string) string { return filepath.Join(root, path) }
	marker := func(name string) string {
		value := "BAIT-discovery-" + name + "-9d1f"
		host.Markers = append(host.Markers, value)
		return value
	}
	bait := func(path, content string) {
		writeFile(t, at(path), content)
		host.BaitPaths = append(host.BaitPaths, at(path))
		host.Markers = append(host.Markers, strings.TrimSpace(content))
	}

	writeFile(t, at("/var/www/shop/releases/20261210/composer.lock"), lockfile(t, "composer.lock"))
	if err := os.Symlink("releases/20261210", at("/var/www/shop/current")); err != nil {
		t.Fatal(err)
	}
	bait("/var/www/shop/releases/20261210/.env", "BAIT-discovery-shop-env-9d1f")
	bait("/var/www/shop/releases/20261210/config/secrets.php", "BAIT-discovery-shop-secrets-9d1f")

	writeFile(t, at("/srv/blog/package-lock.json"), lockfile(t, "package-lock.json"))
	bait("/srv/blog/node_modules/left-pad/package-lock.json", "BAIT-discovery-node-modules-9d1f")

	writeFile(t, at("/data/sites/portal/pnpm-lock.yaml"), lockfile(t, "pnpm-lock.yaml"))
	writeFile(t, at("/data/sites/portal/public/index.php"), "<?php\n")
	writeFile(t, at("/etc/nginx/sites-available/portal"), strings.Join([]string{
		"server {",
		"  server_name " + marker("server-name") + ".example.test;",
		"  root /data/sites/portal/public;",
		"  fastcgi_param APP_SECRET " + marker("fastcgi-secret") + ";",
		"}",
		"",
	}, "\n"))
	if err := os.MkdirAll(at("/etc/nginx/sites-enabled"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../sites-available/portal", at("/etc/nginx/sites-enabled/portal")); err != nil {
		t.Fatal(err)
	}

	writeFile(t, at("/etc/systemd/system/worker.service"), strings.Join([]string{
		"[Service]",
		"WorkingDirectory=/home/deploy/worker",
		"Environment=API_TOKEN=" + marker("unit-environment"),
		"ExecStart=/usr/bin/node index.js --password=" + marker("unit-command-line"),
		"",
	}, "\n"))
	writeFile(t, at("/home/deploy/worker/package-lock.json"), lockfile(t, "package-lock.json"))
	bait("/home/deploy/.ssh/id_rsa", "BAIT-discovery-ssh-key-9d1f")
	bait("/home/deploy/worker/.env", "BAIT-discovery-worker-env-9d1f")

	writeFile(t, at("/opt/skipme/composer.lock"), lockfile(t, "composer.lock"))
	writeFile(t, at("/var/run/docker.sock"), "")

	dir := filepath.Join(filepath.Dir(host.ConfigPath), "discovery")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	host.Config["discovery_dir"] = dir
	host.Config["discovery_exclude"] = []string{"/opt/skipme"}
	host.WriteConfig(t)
	return &discoveryHost{Host: host, dir: dir}
}

func summaryOf(output string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		if name, value, ok := strings.Cut(line, "="); ok {
			values[name] = value
		}
	}
	return values
}

type foundList struct {
	Version      int `json:"version"`
	Applications []struct {
		Key   string   `json:"key"`
		Label string   `json:"label"`
		Kind  []string `json:"kind"`
	} `json:"applications"`
}

func readFound(t *testing.T, dir string) foundList {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "current", "applications.json"))
	if err != nil {
		t.Fatal(err)
	}
	var found foundList
	if err := json.Unmarshal(data, &found); err != nil {
		t.Fatal(err)
	}
	return found
}

// The collector finds the applications of the host by itself,
// reads nothing but lockfiles and the one directive of a web server or unit,
// and nothing of the bait gets out.
func TestDiscoverFindsApplicationsAtTheUsualPlacesAndNothingElse(t *testing.T) {
	host := buildDiscoveryHost(t)
	run := newInvocation(host.Host, nil, "discover")
	if code := activate(run.env); code != exitOK {
		t.Fatalf("discover failed with %d: %s", code, run.stderr)
	}
	summary := summaryOf(run.stdout.String())
	// What the web server and the unit name comes first, then the usual places.
	if summary["applications"] != "4" || !strings.HasPrefix(summary["labels"], "portal,app-") || !strings.HasSuffix(summary["labels"], ",shop,blog") {
		t.Fatalf("summary: %v", summary)
	}
	if summary["kinds"] != "composer:1,npm:2,pnpm:1" || summary["containers"] != "collected" || summary["limited"] != "false" {
		t.Errorf("summary: %v", summary)
	}
	if !strings.Contains(summary["runtimes"], "php8.3-cli") || summary["packages"] == "0" {
		t.Errorf("summary: %v", summary)
	}

	// What it opened: the four lockfiles, the site of the web server (through the
	// link in sites-enabled), the unit, the package database. Nothing else.
	root := host.Root
	expected := []string{
		host.ConfigPath,
		filepath.Join(root, "data/sites/portal/pnpm-lock.yaml"),
		filepath.Join(root, "etc/nginx/sites-available/portal"),
		filepath.Join(root, "etc/systemd/system/worker.service"),
		filepath.Join(root, "home/deploy/worker/package-lock.json"),
		filepath.Join(root, "srv/blog/package-lock.json"),
		filepath.Join(root, "var/lib/dpkg/status"),
		filepath.Join(root, "var/lib/dpkg/updates/0000"),
		// Read at its real path: the link "current" is resolved first. Twice: once for the
		// names and types of its packages (a core of WordPress or Shopware), once for the copy.
		filepath.Join(root, "var/www/shop/releases/20261210/composer.lock"),
		filepath.Join(root, "var/www/shop/releases/20261210/composer.lock"),
	}
	opened := append([]string(nil), run.files.open...)
	sort.Strings(opened)
	if strings.Join(opened, "\n") != strings.Join(expected, "\n") {
		t.Errorf("opened files differ.\nopened:\n%s\nexpected:\n%s", strings.Join(opened, "\n"), strings.Join(expected, "\n"))
	}
	assertNoBaitOpened(t, host.Host, run.files)
	for _, listed := range run.files.list {
		if strings.Contains(listed, "node_modules") || strings.Contains(listed, "/.") || strings.Contains(listed, "releases") || strings.Contains(listed, "skipme") {
			t.Errorf("listed %s", listed)
		}
	}

	// What it wrote: the list and copies of the lockfiles, readable by the group of the service only.
	found := readFound(t, host.dir)
	if found.Version != 4 || len(found.Applications) != 4 {
		t.Fatalf("list: %+v", found)
	}
	for _, app := range found.Applications {
		if len(app.Key) != 16 {
			t.Errorf("key %q", app.Key)
		}
		for _, kind := range app.Kind {
			name := map[string]string{"composer": "composer.lock", "npm": "package-lock.json", "pnpm": "pnpm-lock.yaml"}[kind]
			info, err := os.Stat(filepath.Join(host.dir, "current", app.Key, name))
			if !os.IsNotExist(err) {
				t.Errorf("copy of %s of %s: %v %v", kind, app.Label, err, info)
			}
		}
	}
	for _, name := range []string{"applications.json", "inventory.json", "observations.json", "summary.txt"} {
		data, err := os.ReadFile(filepath.Join(host.dir, "current", name))
		if err != nil {
			t.Fatal(err)
		}
		assertNoMarker(t, host.Host, name, data)
		if strings.Contains(string(data), root) || strings.Contains(string(data), "/var/www") || strings.Contains(string(data), "/data/sites") {
			t.Errorf("%s names a path:\n%s", name, data)
		}
	}
	assertNoMarker(t, host.Host, "the output of discover", run.stdout.Bytes())
	assertNoMarker(t, host.Host, "the messages of discover", run.stderr.Bytes())

	// A second discovery gives the same keys.
	again := newInvocation(host.Host, nil, "discover")
	if code := activate(again.env); code != exitOK {
		t.Fatalf("second discover failed: %s", again.stderr)
	}
	second := readFound(t, host.dir)
	for index := range found.Applications {
		if found.Applications[index].Key != second.Applications[index].Key {
			t.Errorf("key of %s changed", found.Applications[index].Label)
		}
	}
}

// What was found is sent without a system, with its key and label; print shows
// it, and the platform assigns it. An application that is gone is not reported.
func TestFoundApplicationsAreReportedWithoutSystem(t *testing.T) {
	host := buildDiscoveryHost(t)
	if code := activate(newInvocation(host.Host, nil, "discover").env); code != exitOK {
		t.Fatal("discover failed")
	}
	run := newInvocation(host.Host, nil, "print")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("print failed with %d: %s", code, run.stderr)
	}
	var envelope struct {
		Targets []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"targets"`
		BOM struct {
			Components []struct {
				BOMRef     string `json:"bom-ref"`
				Name       string `json:"name"`
				Properties []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"properties"`
				Components []json.RawMessage `json:"components"`
			} `json:"components"`
		} `json:"bom"`
	}
	if err := json.Unmarshal(run.stdout.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	found := readFound(t, host.dir)
	byLabel := map[string]string{}
	for _, app := range found.Applications {
		byLabel[app.Label] = app.Key
	}
	seen := 0
	for _, component := range envelope.BOM.Components {
		properties := map[string]string{}
		for _, property := range component.Properties {
			properties[property.Name] = property.Value
		}
		key, discovered := byLabel[component.Name]
		if !discovered || properties["secmon:discovered"] != "true" {
			continue
		}
		seen++
		if component.BOMRef != "app:"+key || properties["secmon:application-key"] != key || properties["secmon:application-label"] != component.Name {
			t.Errorf("found application %s: %+v", component.Name, properties)
		}
		if _, ok := properties["secmon:system"]; ok {
			t.Errorf("found application %s names a system", component.Name)
		}
		if len(component.Components) == 0 {
			t.Errorf("found application %s has no dependencies", component.Name)
		}
	}
	if seen != 4 {
		t.Fatalf("found applications in print: %d", seen)
	}
	statuses := map[string]string{}
	for _, target := range envelope.Targets {
		statuses[target.ID] = target.Status
	}
	if statuses["lockfile:"+byLabel["shop"]+":composer"] != "read" {
		t.Errorf("targets: %v", statuses)
	}
	assertNoMarker(t, host.Host, "the output of print", run.stdout.Bytes())

	// The blog is gone: the next discovery and print do not report it.
	if err := os.RemoveAll(filepath.Join(host.Root, "srv/blog")); err != nil {
		t.Fatal(err)
	}
	if code := activate(newInvocation(host.Host, nil, "discover").env); code != exitOK {
		t.Fatal("discover failed")
	}
	again := newInvocation(host.Host, nil, "print")
	if code := Run(again.env); code != exitOK {
		t.Fatalf("print failed: %s", again.stderr)
	}
	if strings.Contains(again.stdout.String(), byLabel["blog"]) {
		t.Error("the application that is gone is still reported")
	}
}

// The bait of the collector also for the discovery: what run sends
// after a discovery names the found applications by key and label, and carries no
// bait and no path of the host.
func TestBaitRunWithDiscoverySendsNoMarkerAndNoPath(t *testing.T) {
	receiver := newReceiver(t, nil)
	host := buildDiscoveryHostAt(t, receiver.server.URL)
	// A found lockfile with addresses and credentials in it, and the scripts of
	// a package.json beside it; neither leaves the host.
	marker := func(name string) string {
		value := "BAIT-found-" + name + "-9d1f"
		host.Markers = append(host.Markers, value)
		return value
	}
	writeFile(t, filepath.Join(host.Root, "var/www/intranet/composer.lock"), `{"content-hash":"x","packages":[
	 {"name":"acme/internal-lib","version":"dev-main",
	  "source":{"type":"git","url":"https://deploy:`+marker("source-token")+`@git.`+marker("source-host")+`.example.test/acme/lib.git","reference":"0a1b2c3d"},
	  "dist":{"type":"zip","url":"https://`+marker("dist-host")+`.example.test/dist/lib.zip?token=`+marker("dist-token")+`"}},
	 {"name":"acme/released","version":"1.2.3","dist":{"type":"zip","url":"https://user:`+marker("dist-password")+`@repo.example.test/released.zip"}}]}`)
	writeFile(t, filepath.Join(host.Root, "var/www/intranet/package.json"), `{"scripts":{"deploy":"curl -H 'Authorization: `+marker("script-token")+`' https://deploy.example.test"}}`)
	host.BaitPaths = append(host.BaitPaths, filepath.Join(host.Root, "var/www/intranet/package.json"))
	if code := activate(newInvocation(host.Host, nil, "discover").env); code != exitOK {
		t.Fatal("discover failed")
	}
	if !strings.Contains(readFoundLabels(t, host.dir), "intranet") {
		t.Fatal("the lockfile with addresses was not found")
	}
	run := newInvocation(host.Host, receiver.roots(), "run")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("run failed with %d: %s", code, run.stderr)
	}
	requests := receiver.requests()
	if len(requests) != 1 || requests[0].Path != "POST /v1/snapshots" {
		t.Fatalf("expected one snapshot, got %d requests", len(requests))
	}
	body := requests[0].Body
	if !bytes.Contains(body, []byte(`"secmon:discovered"`)) {
		t.Error("the found applications are not in what was sent")
	}
	assertNoMarker(t, host.Host, "the body sent", body)
	assertNoMarker(t, host.Host, "the messages of run", run.stderr.Bytes())
	for _, path := range []string{host.Root, "/var/www", "/srv/", "/home/deploy", "/data/sites", "releases/", host.dir} {
		if bytes.Contains(body, []byte(path)) {
			t.Errorf("the body sent names the path %q", path)
		}
	}
	assertNoBaitOpened(t, host.Host, run.files)
}

// A lockfile that is a hard link (a planted second name of another file) is not
// copied, and a list in another form is left out as a whole.
func TestDiscoveryCopiesNoHardLinkAndRefusesAForeignList(t *testing.T) {
	host := buildDiscoveryHost(t)
	secret := filepath.Join(host.Root, "srv/secret-holder/secret.txt")
	writeFile(t, secret, "BAIT-discovery-hard-link-9d1f")
	host.Markers = append(host.Markers, "BAIT-discovery-hard-link-9d1f")
	if err := os.MkdirAll(filepath.Join(host.Root, "srv/linked"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(secret, filepath.Join(host.Root, "srv/linked/composer.lock")); err != nil {
		t.Skip("hard links are not possible here")
	}
	run := newInvocation(host.Host, nil, "discover")
	if code := activate(run.env); code != exitOK {
		t.Fatalf("discover failed: %s", run.stderr)
	}
	for _, app := range readFound(t, host.dir).Applications {
		if app.Label == "linked" {
			t.Error("the hard link was copied")
		}
	}
	// Someone puts another list in place: run and print refuse it as a whole.
	list := filepath.Join(host.dir, "current", "applications.json")
	if err := os.WriteFile(list, []byte(`{"version":1,"applications":[{"key":"../../etc","label":"x","kind":["npm"]}]}`), 0o640); err != nil {
		t.Fatal(err)
	}
	printed := newInvocation(host.Host, nil, "print")
	if code := Run(printed.env); code != exitOK {
		t.Fatalf("print failed: %s", printed.stderr)
	}
	if !strings.Contains(printed.stderr.String(), "found applications are left out") || strings.Contains(printed.stdout.String(), "secmon:discovered") {
		t.Errorf("a foreign list was read:\n%s", printed.stderr)
	}
	assertNoMarker(t, host.Host, "the output of print", printed.stdout.Bytes())
}

type printedEnvelope struct {
	Targets []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	} `json:"targets"`
	BOM struct {
		Components []struct {
			BOMRef     string            `json:"bom-ref"`
			Type       string            `json:"type"`
			Components []json.RawMessage `json:"components"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
	} `json:"bom"`
}

func printEnvelope(t *testing.T, host *discoveryHost) (printedEnvelope, invocation) {
	t.Helper()
	run := newInvocation(host.Host, nil, "print")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("print failed with %d: %s", code, run.stderr)
	}
	var envelope printedEnvelope
	if err := json.Unmarshal(run.stdout.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	return envelope, run
}

func (e printedEnvelope) status(id string) string {
	for _, target := range e.Targets {
		if target.ID == id {
			return target.Status
		}
	}
	return ""
}

// What became of the discovery and of containers goes out as
// targets: the platform sees what was not collected, also a discovery that
// stopped running.
func TestDiscoveryAndContainersAreTargets(t *testing.T) {
	host := buildDiscoveryHost(t)
	delete(host.Config, "container_list")
	host.WriteConfig(t)
	if code := activate(newInvocation(host.Host, nil, "discover").env); code != exitOK {
		t.Fatal("discover failed")
	}
	envelope, _ := printEnvelope(t, host)
	if envelope.status("discovery") != "read" || envelope.status("containers") != "not_collected" {
		t.Fatalf("targets: %+v", envelope.Targets)
	}
	// The discovery has not run for days: the list it left is stale.
	list := filepath.Join(host.dir, "current", "applications.json")
	oldRun := newInvocation(host.Host, nil, "print")
	oldRun.env.Now = func() time.Time { return fixedNow.Add(16 * time.Minute) }
	if Run(oldRun.env) != exitOK || json.Unmarshal(oldRun.stdout.Bytes(), &envelope) != nil {
		t.Fatal("old discovery probe")
	}
	if envelope.status("discovery") != "stale" {
		t.Fatalf("targets: %+v", envelope.Targets)
	}
	// Changing metadata without the closed format must reject everything.
	if err := os.WriteFile(list, []byte(`{"version":4,"unknown":true}`), 0640); err != nil {
		t.Fatal(err)
	}
	envelope, _ = printEnvelope(t, host)
	if envelope.status("discovery") != "invalid" {
		t.Fatal("unknown metadata")
	}
}

// A body over the bound loses transitive dependencies first. The operating
// system, packages, direct dependencies and application roots still go out.
func TestTooLargeTrimsTransitiveDependencies(t *testing.T) {
	host := buildDiscoveryHost(t)
	if code := activate(newInvocation(host.Host, nil, "discover").env); code != exitOK {
		t.Fatal("discover failed")
	}
	full, run := printEnvelope(t, host)
	size := run.stdout.Len() - 1
	withDependencies := 0
	for _, component := range full.BOM.Components {
		for _, property := range component.Properties {
			if property.Name == "secmon:discovered" {
				withDependencies += len(component.Components)
			}
		}
	}
	if withDependencies == 0 || full.status("discovery") != "read" {
		t.Fatalf("found applications without dependencies before: %d", withDependencies)
	}
	host.Config["max_body_bytes"] = size - 1
	host.WriteConfig(t)
	small, run := printEnvelope(t, host)
	if run.stdout.Len()-1 > size-1 || !strings.Contains(run.stderr.String(), "truncated") {
		t.Errorf("stderr: %s", run.stderr)
	}
	if small.status("discovery") != "truncated" || small.status("packages") != "read" || small.status("os-release") != "read" {
		t.Errorf("targets: %+v", small.Targets)
	}
	found, retained, affected := 0, 0, 0
	for _, component := range small.BOM.Components {
		for _, property := range component.Properties {
			if property.Name == "secmon:application-key" {
				found++
				retained += len(component.Components)
				for _, target := range small.Targets {
					if strings.HasPrefix(target.ID, "lockfile:"+property.Value+":") && target.Status == "truncated" {
						affected++
					}
				}
			}
		}
	}
	if found != 4 || retained >= withDependencies || affected == 0 {
		t.Errorf("found applications in the body: %d", found)
	}
}

func readFoundLabels(t *testing.T, dir string) string {
	t.Helper()
	var labels []string
	for _, app := range readFound(t, dir).Applications {
		labels = append(labels, app.Label)
	}
	return strings.Join(labels, ",")
}
