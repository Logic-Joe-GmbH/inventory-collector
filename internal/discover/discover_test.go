package discover

import (
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

// A small lockfile of composer that the parser accepts; what is in it does not
// matter to the discovery.
const composerLock = `{"packages":[{"name":"laravel/framework","version":"v11.9.0"}],"packages-dev":[]}`

type testRoot struct {
	t    *testing.T
	root string
	// files: the file access of the last pipeline, with what it opened.
	files *fsaccess.Discovery
}

func newRoot(t *testing.T) *testRoot {
	t.Helper()
	return &testRoot{t: t, root: t.TempDir()}
}

func (r *testRoot) at(path string) string { return filepath.Join(r.root, path) }

func (r *testRoot) file(path, content string) {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Dir(r.at(path)), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(r.at(path), []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *testRoot) dir(path string) {
	r.t.Helper()
	if err := os.MkdirAll(r.at(path), 0o755); err != nil {
		r.t.Fatal(err)
	}
}

func (r *testRoot) link(target, path string) {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Dir(r.at(path)), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Symlink(target, r.at(path)); err != nil {
		r.t.Fatal(err)
	}
}

func (r *testRoot) find(options Options) (Result, *fsaccess.Discovery) {
	r.t.Helper()
	files := fsaccess.NewDiscovery(fsaccess.OS{})
	Allow(files, r.root)
	options.SystemRoot = r.root
	if options.Salt == nil {
		options.Salt = []byte(strings.Repeat("s", 32))
	}
	if options.IsPerson == nil {
		options.IsPerson = func(uint32) bool { return false }
	}
	options.Names, _ = (&config.Config{DiscoveryNoLabels: options.NoLabels}).Names(options.Salt, nil)
	return Find(files, options), files
}

func labels(result Result) string {
	var names []string
	for _, app := range result.Applications {
		names = append(names, app.Label)
	}
	return strings.Join(names, ",")
}

// Links of a user to one directory count once, wherever they lie;
// what a web server names and the usual places of a server come first.
func TestManyLinksToOneDirectoryCountOnce(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/shop/composer.lock", composerLock)
	r.file("/home/svc/big/composer.lock", composerLock)
	for index := 1; index <= 70; index++ {
		r.link("big", "/home/svc/a"+strconv.Itoa(index))
	}
	result, _ := r.find(Options{})
	if len(result.Applications) != 2 || result.Applications[0].Label != "shop" {
		t.Fatalf("found: %s", labels(result))
	}
	if result.Applications[0].Origin != OriginWWW || result.Applications[1].Origin != OriginHome {
		t.Errorf("origins: %+v", result.Applications)
	}
	if result.Limited {
		t.Error("70 links to one directory reached a bound")
	}
}

// A candidate is taken only if its real path stays within the
// directory it was found in; a link out of it is never read.
func TestLinksOutOfTheirPlaceAreNotRead(t *testing.T) {
	r := newRoot(t)
	r.file("/root/projekt/composer.lock", composerLock)
	r.link("/root/projekt", "/home/svc/shop")
	r.link("../../../root/projekt", "/var/www/site/app")
	r.link("/root", "/srv/outside")
	r.file("/var/www/shop/releases/20261210/composer.lock", composerLock)
	r.link("releases/20261210", "/var/www/shop/current")
	result, files := r.find(Options{})
	if labels(result) != "shop" {
		t.Fatalf("found: %s", labels(result))
	}
	// The lockfile of the deployment is read at its real path, through no link.
	if app := result.Applications[0]; app.Dir != "/var/www/shop/releases/20261210" || app.Lockfiles["composer"] != "composer.lock" {
		t.Errorf("lockfile %s in %s", app.Lockfiles["composer"], app.Dir)
	}
	for _, path := range files.Opened() {
		if strings.Contains(path, "/root/") {
			t.Errorf("opened %s", path)
		}
	}
	for _, path := range files.Listed() {
		if strings.Contains(path, "/root") || strings.Contains(path, "releases") {
			t.Errorf("listed %s", path)
		}
	}
}

// Below /home only directories of system and service
// accounts are looked into; a directory of a person counts where a unit or a web
// server names it. Below /srv the name of a person's directory is never a label.
func TestDirectoriesOfPersons(t *testing.T) {
	r := newRoot(t)
	r.file("/home/bob/shop/composer.lock", composerLock)
	r.file("/home/deploy/worker/composer.lock", composerLock)
	r.file("/etc/systemd/system/worker.service", "[Service]\nWorkingDirectory=/home/deploy/worker\n")
	r.file("/srv/alice/app/composer.lock", composerLock)
	persons := map[uint64]bool{}
	for _, path := range []string{"/home/bob", "/home/deploy", "/home/deploy/worker", "/srv/alice"} {
		info, err := os.Stat(r.at(path))
		if err != nil {
			t.Fatal(err)
		}
		persons[fsaccess.InfoOf(info).Ino] = true
	}
	// Persons are told by the inode of their directory here: every file of the
	// test belongs to the same account.
	files := fsaccess.NewDiscovery(inodeOwners{inner: fsaccess.OS{}, persons: persons})
	Allow(files, r.root)
	result := Find(files, Options{
		SystemRoot: r.root, Salt: []byte(strings.Repeat("s", 32)), Names: testPolicy(),
		IsPerson: func(uid uint32) bool { return uid == personUID },
	})
	got := map[string]Application{}
	for _, app := range result.Applications {
		if !strings.HasPrefix(app.Label, "app-") {
			t.Errorf("personal label %q", app.Label)
		}
		got[app.Origin] = app
	}
	if _, ok := got[OriginHome]; ok || len(result.Applications) != 2 {
		t.Errorf("a directory of a person below /home was looked into: %s", labels(result))
	}
	if app, ok := got[OriginUnit]; !ok || app.Origin != OriginUnit || app.Owner != OwnerUser {
		t.Errorf("worker: %+v (%s)", app, labels(result))
	}
	if got[OriginSrv].Owner != OwnerUser || strings.Contains(labels(result), "alice") {
		t.Errorf("the name of a person's directory is a label: %s", labels(result))
	}
	if app, ok := got[OriginSrv]; !ok || app.Origin != OriginSrv {
		t.Errorf("the application below /srv/alice: %s", labels(result))
	}
	// The home of bob holds a lockfile and was not looked into: it is counted
	// (deploy's is not: its application was found through the unit).
	if result.SkippedPersons != 1 {
		t.Errorf("skipped homes of persons: %d", result.SkippedPersons)
	}
	// Included by the administrator, it is looked into.
	included := Find(files, Options{
		SystemRoot: r.root, Salt: []byte(strings.Repeat("s", 32)), Names: testPolicy(), Include: []string{"/home/bob"},
		IsPerson: func(uid uint32) bool { return uid == personUID },
	})
	if included.SkippedPersons != 0 || len(included.Applications) != 3 || strings.Contains(labels(included), "shop") {
		t.Errorf("included: %s, skipped %d", labels(included), included.SkippedPersons)
	}
}

// personUID: the owner inodeOwners reports for the directories of persons.
const personUID = 4242

// inodeOwners reports the directories it knows by inode as belonging to a person.
type inodeOwners struct {
	inner   fsaccess.OS
	persons map[uint64]bool
}

func (o inodeOwners) Open(path string) (io.ReadCloser, error) { return o.inner.Open(path) }

func (o inodeOwners) Stat(path string) (fsaccess.Info, error) {
	info, err := o.inner.Stat(path)
	if err == nil && o.persons[info.Ino] {
		info.UID = personUID
	}
	return info, err
}

func (o inodeOwners) ReadDir(path string) ([]string, error) { return o.inner.ReadDir(path) }

func (o inodeOwners) OpenDirNoFollow(root, rel string) (fsaccess.Dir, error) {
	dir, err := o.inner.OpenDirNoFollow(root, rel)
	if err != nil {
		return nil, err
	}
	return ownedDir{Dir: dir, persons: o.persons}, nil
}

type ownedDir struct {
	fsaccess.Dir
	persons map[uint64]bool
}

func (d ownedDir) Info() (fsaccess.Info, error) {
	info, err := d.Dir.Info()
	if err == nil && d.persons[info.Ino] {
		info.UID = personUID
	}
	return info, err
}
func (o inodeOwners) Readlink(path string) (string, error) { return o.inner.Readlink(path) }

// A lockfile that is mostly holes is no lockfile, and what one
// discovery copies is bounded over all files.
func TestSparseFilesAndTheBoundOverAllCopies(t *testing.T) {
	r := newRoot(t)
	r.dir("/var/www/holes")
	sparse, err := os.Create(r.at("/var/www/holes/composer.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sparse.Truncate(40 << 20); err != nil {
		t.Fatal(err)
	}
	sparse.Close()
	for _, name := range []string{"a", "b", "c"} {
		r.file("/var/www/"+name+"/composer.lock", composerLock+strings.Repeat(" ", 1000))
	}
	saved := maxTotalBytes
	maxTotalBytes = 2500
	defer func() { maxTotalBytes = saved }()
	result, _ := r.find(Options{})
	if labels(result) != "a,b" || !result.Limited {
		t.Fatalf("found %s, limited %v", labels(result), result.Limited)
	}
}

// "current" is a link to a generation, replaced in one step; the
// generation before stays for a run that still reads it, older ones go, and
// the layout before (current/ as a directory) is taken over.
func TestGenerationsReplaceCurrentInOneStep(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/shop/composer.lock", composerLock)
	dir := filepath.Join(t.TempDir(), "discovery")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	// Migration removes the old layout before handing the directory over.
	uid := uint32(os.Getuid())
	var generations []string
	for round := 0; round < 3; round++ {
		result, files := r.find(Options{})
		if _, err := Write(files, dir, result, uid); err != nil {
			t.Fatal(err)
		}
		target, err := os.Readlink(filepath.Join(dir, "current"))
		if err != nil || !genPattern.MatchString(target) {
			t.Fatalf("current: %q %v", target, err)
		}
		generations = append(generations, target)
		list, gen := Current(dir)
		found, err := Load(fsaccess.OS{}, list, gen, uid)
		if err != nil || len(found.Applications) != 1 || found.Applications[0].Path != "" {
			t.Fatalf("load: %+v %v", found, err)
		}
		if found.Applications[0].Origin != OriginWWW || found.Applications[0].Owner != OwnerSystem {
			t.Errorf("origin and owner: %+v", found.Applications[0])
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	want := map[string]bool{"salt": true, "attempt": true, "complete": true, "current": true, generations[1]: true, generations[2]: true}
	if len(names) != len(want) {
		t.Fatalf("left in the directory: %v", names)
	}
	for _, name := range names {
		if !want[name] {
			t.Errorf("left in the directory: %s", name)
		}
	}
}

// The list says whether a bound was reached and what became of
// containers; an older list without them is still read.
func TestTheListCarriesBoundsAndContainers(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/shop/composer.lock", composerLock)
	r.file("/var/run/docker.sock", "")
	dir := filepath.Join(t.TempDir(), "discovery")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	result, files := r.find(Options{})
	if result.Containers != ContainersNotCollected {
		t.Fatalf("containers %s", result.Containers)
	}
	if _, err := Write(files, dir, result, uid); err != nil {
		t.Fatal(err)
	}
	list, gen := Current(dir)
	found, err := Load(fsaccess.OS{}, list, gen, uid)
	if err != nil || found.Containers != ContainersNotCollected || found.Limited || found.Written.IsZero() {
		t.Fatalf("load: %+v %v", found, err)
	}
	older := `{"version":1,"applications":[{"key":"0123456789abcdef","label":"shop","kind":["composer"]}]}`
	if err := os.WriteFile(filepath.Join(gen, "applications.json"), []byte(older), 0o640); err != nil {
		t.Fatal(err)
	}
	found, err = Load(fsaccess.OS{}, list, gen, uid)
	if err == nil || len(found.Applications) != 0 {
		t.Fatalf("older list: %+v %v", found, err)
	}
}

// A lockfile that is replaced between the search and the copy (a deployment
// in the night) is not copied, and that does not end silently: the list
// counts it, and Load gives the count to run.
func TestAFailedCopyIsCountedNotSilent(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/shop/composer.lock", composerLock)
	r.file("/var/www/blog/composer.lock", composerLock)
	dir := filepath.Join(t.TempDir(), "discovery")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	result, files := r.find(Options{})
	if len(result.Applications) != 2 {
		t.Fatalf("found %d applications", len(result.Applications))
	}
	// Another file with the same name, written after the search.
	shop := r.at("/var/www/shop/composer.lock")
	if err := os.Rename(shop, shop+".old"); err != nil {
		t.Fatal(err)
	}
	r.file("/var/www/shop/composer.lock", composerLock)
	written, err := Write(files, dir, result, uid)
	if err != nil {
		t.Fatal(err)
	}
	if written.CopyFailed != 1 || len(written.Applications) != 1 || written.Applications[0].Label != "blog" {
		t.Fatalf("written: %d failed, %+v", written.CopyFailed, written.Applications)
	}
	// The reason goes to the journal: which kind of which application, and why, never where.
	if len(written.CopyErrors) != 1 || written.CopyErrors[0] != "composer of shop: not the file that was found" {
		t.Fatalf("reasons: %q", written.CopyErrors)
	}
	// A reason of the system names no path either.
	if got := withoutPath(&fs.PathError{Op: "write", Path: "/var/www/shop/composer.lock", Err: syscall.EFBIG}); got != syscall.EFBIG.Error() {
		t.Fatalf("withoutPath: %q", got)
	}
	list, gen := Current(dir)
	found, err := Load(fsaccess.OS{}, list, gen, uid)
	if err != nil || found.CopyFailed != 1 || len(found.Applications) != 1 {
		t.Fatalf("load: %+v %v", found, err)
	}
	summary, err := os.ReadFile(filepath.Join(gen, "summary.txt"))
	if err != nil || !strings.Contains(string(summary), "copy_failed=1\n") {
		t.Fatalf("summary: %q %v", summary, err)
	}
	// The next search copies again, and the count is gone.
	result, files = r.find(Options{})
	written, err = Write(files, dir, result, uid)
	if err != nil || written.CopyFailed != 0 || len(written.Applications) != 2 {
		t.Fatalf("second write: %d failed, %d applications, %v", written.CopyFailed, len(written.Applications), err)
	}
}

// A person's own directory below /var/www is found as hers, named
// not after her, and a link of hers out of it is not read.
func TestDirectoryOfAPersonBelowVarWww(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/bob/app/composer.lock", composerLock)
	r.file("/root/projekt/composer.lock", composerLock)
	r.link("../../../root/projekt", "/var/www/bob/other")
	info, err := os.Stat(r.at("/var/www/bob"))
	if err != nil {
		t.Fatal(err)
	}
	persons := map[uint64]bool{fsaccess.InfoOf(info).Ino: true}
	appInfo, err := os.Stat(r.at("/var/www/bob/app"))
	if err != nil {
		t.Fatal(err)
	}
	persons[fsaccess.InfoOf(appInfo).Ino] = true
	files := fsaccess.NewDiscovery(inodeOwners{inner: fsaccess.OS{}, persons: persons})
	Allow(files, r.root)
	result := Find(files, Options{
		SystemRoot: r.root, Salt: []byte(strings.Repeat("s", 32)), Names: testPolicy(),
		IsPerson: func(uid uint32) bool { return uid == personUID },
	})
	if len(result.Applications) != 1 {
		t.Fatalf("found: %s", labels(result))
	}
	app := result.Applications[0]
	if app.Origin != OriginWWW || app.Owner != OwnerUser || app.Label == "bob" || app.Dir != "/var/www/bob/app" {
		t.Errorf("found: %+v", app)
	}
}

// A person swaps her directory for a link to a file she may not read,
// again and again, while the discovery runs. Whatever the timing, no copy is
// ever made of the file behind the link.
func TestASwappedDirectoryNeverLeadsOut(t *testing.T) {
	r := newRoot(t)
	const own = `{"packages":[{"name":"bob/own","version":"v1.0.0"}],"packages-dev":[]}`
	const secret = `{"packages":[{"name":"secret/BAIT-swap-9d1f","version":"v9.9.9"}],"packages-dev":[]}`
	r.file("/var/www/bob/app/composer.lock", own)
	r.file("/root/projekt/composer.lock", secret)
	dir := filepath.Join(t.TempDir(), "discovery")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	app, parked, link := r.at("/var/www/bob/app"), r.at("/var/www/bob/app.parked"), "../../../root/projekt"
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if os.Rename(app, parked) == nil {
				_ = os.Symlink(link, app)
				_ = os.Remove(app)
				_ = os.Rename(parked, app)
			}
		}
	}()
	defer func() {
		close(stop)
		<-done
	}()
	copies := 0
	for round := 0; round < 400; round++ {
		result, files := r.find(Options{})
		written, err := Write(files, dir, result, uid)
		if err != nil {
			t.Fatal(err)
		}
		_, gen := Current(dir)
		if len(written.Applications) > 0 {
			data, err := os.ReadFile(filepath.Join(gen, inventoryFile))
			if err != nil {
				t.Fatal(err)
			}
			copies++
			if strings.Contains(string(data), "BAIT-swap") {
				t.Fatalf("round %d: foreign data", round)
			}
		}
	}
	if copies == 0 {
		t.Log("the own lockfile was never caught between two swaps")
	}
}

func testPolicy() *identity.Policy {
	p, _ := (&config.Config{}).Names([]byte(strings.Repeat("s", 32)), nil)
	return p
}
func fixtureStore(dir string, uid uint32) Store {
	return Store{dir, strings.Repeat("f", 32), uid, uint32(os.Getgid()), time.Now().UTC()}
}
func Write(files *fsaccess.Discovery, dir string, result Result, uid uint32) (Result, error) {
	s := fixtureStore(dir, uid)
	if _, err := os.Stat(filepath.Join(dir, "salt")); os.IsNotExist(err) {
		if err := os.WriteFile(filepath.Join(dir, "salt"), []byte(strings.Repeat("s", 32)), 0600); err != nil {
			return result, err
		}
	}
	a, b, err := s.Begin(false, readers.NewBudget())
	if err != nil {
		return result, err
	}
	names := testPolicy()
	l, inv, obs := assembleSources(files, &result, &config.Config{}, Stamp{a.Generation, s.Now}, true, names, nil)
	if hasJS(inv.Targets) {
		l.KeyID = names.KeyID()
		inv.JSProof = jsProof(l)
	}
	if err := s.publish(a, l, inv, obs, result, b); err != nil {
		return result, err
	}
	_, _, err = s.Begin(true, readers.NewBudget())
	return result, err
}
func Current(dir string) (string, string) {
	name, _ := os.Readlink(filepath.Join(dir, "current"))
	return filepath.Join(dir, name, listFile), filepath.Join(dir, name)
}
func Load(_ fsaccess.FS, _, gen string, uid uint32) (Found, error) {
	return fixtureStore(filepath.Dir(gen), uid).Load(&config.Config{})
}

func TestRegistryUsesResolvedReleaseAndOnlyCoveredHostFiles(t *testing.T) {
	r := newRoot(t)
	r.file("/var/www/service/releases/42/composer.lock", composerLock)
	r.file("/var/www/service/releases/42/node_modules/.package-lock.json", "{}")
	r.link("releases/42", "/var/www/service/current")
	result, _ := r.find(Options{})
	if len(result.Applications) != 1 {
		t.Fatal("missing release")
	}
	app := result.Applications[0]
	host := registeredApplication(app, true)
	if !strings.HasSuffix(host.Dir, "/var/www/service/releases/42") || len(host.Covered) != 1 || host.Covered[0] != "composer.lock" {
		t.Fatal(host)
	}
	if len(registeredApplication(app, false).Covered) != 0 {
		t.Fatal("container manifest suppressed")
	}
}
