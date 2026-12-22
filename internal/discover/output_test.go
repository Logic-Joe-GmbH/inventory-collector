package discover

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/observe"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
)

func generation(t *testing.T) (Store, *config.Config) {
	t.Helper()
	r := newRoot(t)
	r.file("/var/www/blog/composer.lock", composerLock)
	result, files := r.find(Options{})
	dir := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(dir, 0750); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	if _, err := Write(files, dir, result, uid); err != nil {
		t.Fatal(err)
	}
	s := fixtureStore(dir, uid)
	cfg := &config.Config{}
	if f, err := s.Load(cfg); err != nil || len(f.Applications) != 1 {
		t.Fatalf("generation: %v %+v", err, f)
	}
	return s, cfg
}
func TestStartBeforeSearchAndFailure(t *testing.T) {
	s, cfg := generation(t)
	next := s
	next.Activation = strings.Repeat("b", 32)
	if _, err := next.Load(cfg); err == nil {
		t.Fatal("failed activation inherited old result")
	}
	if _, _, err := next.Begin(false, readers.NewBudget()); err != nil {
		t.Fatal(err)
	}
	if _, err := next.Load(cfg); err == nil {
		t.Fatal("failed scan inherited old pointer")
	}
	if _, err := s.Load(cfg); err == nil {
		t.Fatal("superseded attempt")
	}
}
func TestSearchClockAttempt(t *testing.T) {
	for _, mode := range []string{"old", "duplicate", "changed", "future", "duration"} {
		t.Run(mode, func(t *testing.T) {
			s, cfg := generation(t)
			f, err := s.Load(cfg)
			if err != nil || f.Started.IsZero() || !f.Started.Equal(f.Written) {
				t.Fatal("missing verified start", err)
			}
			file := filepath.Join(s.Dir, "attempt")
			data, err := os.ReadFile(file)
			var a Attempt
			if err != nil || !strict(data, &a) {
				t.Fatal("attempt", err)
			}
			switch mode {
			case "old":
				data = append(data[:bytes.Index(data, []byte(`,"started_at"`))], '}')
			case "duplicate":
				data = bytes.Replace(data, []byte(`"started_at":`), []byte(`"started_at":null,"started_at":`), 1)
			case "changed":
				a.Started = a.Started.Add(-time.Second)
				data, _ = json.Marshal(a)
			case "future":
				a.Started = a.Started.Add(time.Nanosecond)
				data, _ = json.Marshal(a)
			case "duration":
				a.Started = a.Started.Add(-15*time.Minute - time.Nanosecond)
				data, _ = json.Marshal(a)
			}
			if os.WriteFile(file, data, 0640) != nil || mode != "changed" && os.WriteFile(filepath.Join(s.Dir, "complete"), data, 0640) != nil {
				t.Fatal("fixture")
			}
			if _, err := s.Load(cfg); !errors.Is(err, invalid) {
				t.Fatal("accepted inconsistent generation", err)
			}
		})
	}
}

func TestSearchClockContainerSource(t *testing.T) {
	end := time.Unix(1800000000, 0).UTC()
	a := Attempt{Started: end.Add(-time.Minute)}
	id := strings.Repeat("c", 32)
	var inv inventory
	start := a.Started.Add(-10 * time.Minute)
	if err := attachContainers(&inv, containers.Report{List: containers.Target{
		ID: "containers", Generation: id, StartedAt: start.Format(time.RFC3339Nano),
	}}); err != nil {
		t.Fatal(err)
	}
	if got, err := a.measurement(end, inv.Targets, inv.Source); err != nil || got != start {
		t.Fatal("lost original list start", got, err)
	}
	for _, source := range []*ContainerSource{nil, {Generation: strings.Repeat("a", 32), Started: start},
		{Generation: id}, {Generation: id, Started: end.Add(time.Nanosecond)}, {Generation: id, Started: start.Add(-time.Nanosecond)}} {
		if _, err := a.measurement(end, inv.Targets, source); err == nil {
			t.Fatal("unbound source")
		}
	}
	if _, err := a.measurement(end, nil, inv.Source); err == nil {
		t.Fatal("orphaned list proof")
	}
	inv.Source.Started = end
	if got, err := a.measurement(end, inv.Targets, inv.Source); err != nil || got != a.Started {
		t.Fatal("later list replaced search beginning")
	}
}

func TestOldGeneration(t *testing.T) {
	s, cfg := generation(t)
	s.Now = s.Now.Add(15*time.Minute + time.Second)
	if _, err := s.Load(cfg); !errors.Is(err, Stale) {
		t.Fatalf("stale: %v", err)
	}
}
func TestHashOwnerAndSalt(t *testing.T) {
	for _, name := range []string{"owner", "group", "salt", "hardlink", "mode", "size", "hash", "unknown", "duplicate", "link"} {
		t.Run(name, func(t *testing.T) {
			s, cfg := generation(t)
			l, g := Current(s.Dir)
			p := filepath.Join(g, inventoryFile)
			var err error
			switch name {
			case "owner":
				s.UID++
			case "group":
				s.GID++
			case "salt":
				err = os.Remove(filepath.Join(s.Dir, "salt"))
			case "hardlink":
				err = os.Link(p, p+".link")
			case "mode":
				err = os.Chmod(p, 0660)
			case "size":
				err = os.Truncate(p, readers.MaxInventory+1)
			case "hash":
				err = os.WriteFile(p, []byte("{}"), 0640)
			case "link":
				err = os.Rename(p, p+".real")
				if err == nil {
					err = os.Symlink(p+".real", p)
				}
			default:
				b, e := os.ReadFile(l)
				if e != nil {
					t.Fatal(e)
				}
				extra := `"version":4,`
				if name == "unknown" {
					extra = `"extra":1,`
				}
				err = os.WriteFile(l, append([]byte("{"+extra), b[1:]...), 0640)
			}
			if err != nil {
				t.Fatal(err)
			}
			if f, e := s.Load(cfg); e == nil || f.Document != nil {
				t.Fatal("accepted invalid generation")
			}
		})
	}
}
func TestRetryOnceAndSharedBudget(t *testing.T) {
	s, cfg := generation(t)
	a, b, err := s.Begin(false, readers.NewBudget())
	if err != nil {
		t.Fatal(err)
	}
	usage := b.Usage()
	usage.Bytes = readers.MaxBytes - 42
	usage.Checksums = 123
	usage.Containers = 14
	usage.Opens = 35
	b, err = readers.Resume(usage)
	if err != nil {
		t.Fatal(err)
	}
	r := Result{Reason: "mount_skipped", Retry: true, Containers: ContainersNotCollected, ContentDirsOf: ContentDirsFingerprint(nil)}
	l, inv, o := assemble(nil, &r, cfg, Stamp{a.Generation, s.Now})
	if err := s.publish(a, l, inv, o, r, b); err != nil {
		t.Fatal(err)
	}
	other := s
	other.Activation = strings.Repeat("d", 32)
	if _, next, _ := other.Begin(true, readers.NewBudget()); next != nil {
		t.Fatal("replayed across activations")
	}
	s.Now = s.Now.Add(time.Minute)
	second, b2, err := s.Begin(true, readers.NewBudget())
	if err != nil || b2 == nil || second.Generation == a.Generation || !second.Second || second.Started != a.Started {
		t.Fatal("missing second attempt", err)
	}
	got := b2.Usage()
	if got.Bytes != usage.Bytes || got.Opens != usage.Opens || got.Checksums != 123 || got.Containers != 14 || !got.Started.Equal(usage.Started) {
		t.Fatal(got)
	}
	if _, err := os.Lstat(filepath.Join(s.Dir, "retry")); !os.IsNotExist(err) {
		t.Fatal("retry not consumed")
	}
	if _, err := s.Load(cfg); err == nil {
		t.Fatal("first view still eligible")
	}
	l, inv, o = assemble(nil, &r, cfg, Stamp{second.Generation, s.Now})
	if err := s.publish(second, l, inv, o, r, b2); err != nil {
		t.Fatal(err)
	}
	if _, third, _ := s.Begin(true, readers.NewBudget()); third != nil {
		t.Fatal("third search")
	}
	f, err := s.Load(cfg)
	if err != nil || len(f.Applications) != 0 || f.Reason != "mount_skipped" {
		t.Fatal("lost gap", err)
	}
}
func TestExhaustedRetry(t *testing.T) {
	s, _ := generation(t)
	a, b, err := s.Begin(false, readers.NewBudget())
	if err != nil {
		t.Fatal(err)
	}
	u := b.Usage()
	u.Bytes = readers.MaxBytes
	data, _ := json.Marshal(retryMarker{a, u})
	if s.replace("retry", data) != nil {
		t.Fatal("fixture")
	}
	if _, next, _ := s.Begin(true, readers.NewBudget()); next != nil {
		t.Fatal("exhausted")
	}
}
func TestRunRechecksNames(t *testing.T) {
	s, cfg := generation(t)
	file, g := Current(s.Dir)
	data, _ := os.ReadFile(file)
	body, _ := os.ReadFile(filepath.Join(g, inventoryFile))
	var l list
	var inv inventory
	if !strict(data, &l) || !strict(body, &inv) {
		t.Fatal("fixture")
	}
	a := &l.Applications[0]
	a.Owner = OwnerUser
	for i, p := range inv.Components[0].Properties {
		if p.Name == "secmon:application-owner" {
			inv.Components[0].Properties[i].Value = OwnerUser
		}
	}
	body, _ = json.Marshal(inv)
	l.Inventory = ref(body)
	data, _ = json.Marshal(l)
	if os.WriteFile(file, data, 0640) != nil || os.WriteFile(filepath.Join(g, inventoryFile), body, 0640) != nil {
		t.Fatal("fixture")
	}
	if _, err := s.Load(cfg); err == nil {
		t.Fatal("personal label survived correct hash")
	}
}
func TestSwitchesAndForeignReferences(t *testing.T) {
	s, cfg := generation(t)
	cfg.NoNames = true
	if _, err := s.Load(cfg); err == nil {
		t.Error("name switch")
	}
	cfg.NoNames = false
	cfg.Collect = []string{}
	if _, err := s.Load(cfg); err == nil {
		t.Error("selection")
	}
	cfg.Collect = nil
	file, g := Current(s.Dir)
	data, _ := os.ReadFile(file)
	body, _ := os.ReadFile(filepath.Join(g, inventoryFile))
	var l list
	var inv inventory
	if !strict(data, &l) || !strict(body, &inv) {
		t.Fatal("fixture")
	}
	for _, bad := range []string{"https://example.test", "app:foreign/npm/tool", "/home/name"} {
		inv.Components[0].Components[0].BOMRef = bad
		body, _ = json.Marshal(inv)
		l.Inventory = ref(body)
		data, _ = json.Marshal(l)
		if os.WriteFile(file, data, 0640) != nil || os.WriteFile(filepath.Join(g, inventoryFile), body, 0640) != nil {
			t.Fatal("fixture")
		}
		if _, err := s.Load(cfg); err == nil {
			t.Fatal("foreign ref")
		}
	}
}
func TestAccountHomesAndAliases(t *testing.T) {
	r := newRoot(t)
	r.file("/srv/custom/private/composer.lock", composerLock)
	r.link("private", "/srv/custom/current")
	files := fsaccess.NewDiscovery(fsaccess.OS{})
	Allow(files, r.root)
	salt := bytes.Repeat([]byte{1}, 32)
	policy, _ := (&config.Config{}).Names(salt, []string{"/srv/custom/private"})
	result := Find(files, Options{Salt: salt, Names: policy, SystemRoot: r.root, IsPerson: func(uint32) bool { return false }})
	if len(result.Applications) != 1 || !strings.HasPrefix(result.Applications[0].Label, "app-") {
		t.Fatal(labels(result))
	}
}
func FuzzGeneration(f *testing.F) {
	cfg := &config.Config{}
	stamp := Stamp{"gen-1234567890abcdef", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	store := Store{Now: stamp.Collected}
	l, inv, o := assemble(nil, &Result{Containers: ContainersNotCollected}, cfg, stamp)
	ib, _ := json.Marshal(inv)
	ob, _ := json.Marshal(o)
	l.Inventory, l.Observations = ref(ib), ref(ob)
	lb, _ := json.Marshal(l)
	if _, err := store.decode(cfg, stamp.Generation, lb, ib, ob); err != nil {
		f.Fatal("invalid seed", err)
	}
	for i, data := range [][]byte{lb, ib, ob} {
		f.Add(uint8(i), data)
		for _, extra := range []string{`"generation":"gen-1234567890abcdef",`, `"unknown":0,`, `"nested":` + strings.Repeat("[", 80) + strings.Repeat("]", 80) + ",", `"label":"private",`, `"no_names":true,`} {
			f.Add(uint8(i), append([]byte("{"+extra), data[1:]...))
		}
	}
	f.Fuzz(func(t *testing.T, index uint8, data []byte) {
		if len(data) > readers.MaxInventory+1 {
			return
		}
		files := [3][]byte{lb, ib, ob}
		index %= 3
		files[index] = data
		// Recompute valid references for hostile inventory and observations.
		// This drives field validation even for mutated, noncanonical contents.
		if index != 0 {
			m := l
			m.Inventory, m.Observations = ref(files[1]), ref(files[2])
			files[0], _ = json.Marshal(m)
		}
		got, err := store.decode(cfg, stamp.Generation, files[0], files[1], files[2])
		if err != nil {
			if got.Document != nil {
				t.Fatal("partial acceptance")
			}
			return
		}
		v := []any{new(list), new(inventory), new(Observations)}[index]
		if !strict(data, v) || got.Document == nil || !got.Written.Equal(stamp.Collected) {
			t.Fatal("invalid result")
		}
	})
}

func TestUnavailableObservationValues(t *testing.T) {
	cfg := &config.Config{Collect: []string{"processes", "resources", "ports"}}
	_, _, o := assemble(nil, &Result{}, cfg, Stamp{})
	for i := range o.Targets {
		for _, status := range []string{"partial", "truncated", "read", "not_collected"} {
			o.Targets[i].Status = status
			if validObservationSlots(cfg, o, nil, testPolicy()) != (status != "read") {
				t.Errorf("%s %s", o.Targets[i].Kind, status)
			}
		}
	}
}

func TestNoPublicationUntilSecondProof(t *testing.T) {
	s, cfg := generation(t)
	a, b, err := s.Begin(false, readers.NewBudget())
	if err != nil {
		t.Fatal(err)
	}
	r := Result{Containers: ContainersNotCollected}
	l, inv, o := assemble(nil, &r, cfg, Stamp{a.Generation, s.Now})
	if err := s.publish(a, l, inv, o, r, b); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(cfg); err == nil {
		t.Fatal("missing second self-check")
	}
	if _, next, err := s.Begin(true, readers.NewBudget()); err != nil || next != nil {
		t.Fatal("unmarked retry", err)
	}
	if _, err := s.Load(cfg); err != nil {
		t.Fatal(err)
	}
}
func TestStartMarkerAndPendingMigration(t *testing.T) {
	s, cfg := generation(t)
	if s.UID == 0 {
		t.Skip("setup needs a non-root search uid")
	}
	admin := filepath.Join(t.TempDir(), "admin")
	if err := os.Mkdir(admin, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(admin, name), []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	load := func(want bool) {
		t.Helper()
		trusted, err := Installed(s.Dir, admin, s.UID, s.Now)
		if err == nil {
			_, err = trusted.Load(cfg)
		}
		if (err == nil) != want {
			t.Fatalf("expected valid=%t got %v", want, err)
		}
	}
	write("discovery.uid", strconv.Itoa(int(s.UID))+"\n")
	load(false)
	write("discovery.start", s.Activation+" "+CheckFailed+"\n")
	load(false)
	write("discovery.start", s.Activation+" ok\n")
	load(true)
	write("discovery-migration.pending", "pending\n")
	load(false)
}

func TestDocumentedWireExample(t *testing.T) {
	s := Store{Now: time.Date(2026, 12, 16, 12, 0, 1, 0, time.UTC)}
	cfg := &config.Config{Collect: []string{}, NoNames: true}
	list := []byte(`{"generation":"gen-1234567890abcdef","collected_at":"2026-12-16T12:00:00Z","version":4,"collect":[],"no_names":true,"discovery_no_labels":false,"inventory":{"bytes":104,"sha256":"20d1ad7d91f471cacd08239cbe5b17fe9f711f215fa3c67ed1d33f2ac363dceb"},"observations":{"bytes":268,"sha256":"ae1ce3b2a826cee6969c71a79205a3b0fc772f24b80b30044f929c83b1456977"},"applications":[],"containers":"not_collected","limited":false,"skipped_persons":0,"skipped_homes":0,"unreadable":0,"cms_content_dirs_of":""}`)
	inv := []byte(`{"generation":"gen-1234567890abcdef","collected_at":"2026-12-16T12:00:00Z","targets":[],"components":[]}`)
	obs := []byte(`{"generation":"gen-1234567890abcdef","collected_at":"2026-12-16T12:00:00Z","targets":[{"id":"processes","kind":"processes","status":"not_collected"},{"id":"resources","kind":"resources","status":"not_collected"},{"id":"ports","kind":"ports","status":"not_collected"}]}`)
	if _, err := s.decode(cfg, "gen-1234567890abcdef", list, inv, obs); err != nil {
		t.Fatal(err)
	}
}

func TestSeparateApplicationAndInstanceKeys(t *testing.T) {
	r := newRoot(t)
	r.file("/srv/sample/composer.lock", composerLock)
	result, files := r.find(Options{NoLabels: true})
	cfg := &config.Config{NoNames: true}
	l, inv, o := assemble(files, &result, cfg, Stamp{})
	if len(l.Applications) != 1 || len(l.Applications[0].Key) != 16 || len(l.Applications[0].Instance) != 64 {
		t.Fatal("keys")
	}
	if err := instancesForSelection(testPolicy(), result.Applications, &inv); err != nil {
		t.Fatal(err)
	}
	names, err := cfg.Names([]byte(strings.Repeat("s", 32)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := protectApplications(names, result.Applications, &l, &inv); err != nil {
		t.Fatal(err)
	}
	if _, err := validate(cfg, l, inv, o); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"secret", strings.Repeat("0", 64), strings.Repeat("B", 64)} {
		l.KeyID = bad
		if _, err := validate(cfg, l, inv, o); err == nil {
			t.Fatal("invalid key source accepted")
		}
	}
	l.KeyID = testPolicy().KeyID()
	if f, err := validate(cfg, l, inv, o); err != nil || f.KeyID != l.KeyID {
		t.Fatal("missing key source")
	}
	l.Applications[0].Instance = identity.InstanceKey(strings.Repeat("b", 64))
	if _, err := validate(cfg, l, inv, o); err == nil {
		t.Fatal("instance replaced")
	}
}

func TestDisabledFamiliesCannotHideBehindTargetStatus(t *testing.T) {
	r := newRoot(t)
	r.file("/srv/sample/composer.lock", composerLock)
	result, files := r.find(Options{})
	cfg := &config.Config{Collect: []string{"cms"}}
	l, inv, o := assemble(files, &result, cfg, Stamp{})
	l.Containers = ContainersNotCollected
	if len(inv.Targets) != 1 {
		t.Fatal("missing source")
	}
	inv.Targets[0].Status = "not_collected"
	inv.Components[0].Components = nil
	if err := instancesForSelection(testPolicy(), result.Applications, &inv); err != nil {
		t.Fatal(err)
	}
	if _, err := validate(cfg, l, inv, o); err == nil {
		t.Fatal("disabled source disclosed an app")
	}
	l, inv, o = assemble(nil, &Result{Containers: ContainersCollected}, cfg, Stamp{})
	if _, err := validate(cfg, l, inv, o); err == nil {
		t.Fatal("disabled containers")
	}
}
func TestProbeWithoutOutputNeverPublishes(t *testing.T) {
	r := newRoot(t)
	r.file("/srv/sample/composer.lock", composerLock)
	s := Scan{Config: &config.Config{}, Root: r.root, Files: fsaccess.OS{}, IsPerson: func(uint32) bool { return false }, Dry: true}
	a, err := s.Run("")
	if err != nil || len(a.Applications) != 1 {
		t.Fatal(err)
	}
	b, err := s.Run("")
	if err != nil || len(b.Applications) != 1 {
		t.Fatal(err)
	}
	if a.Applications[0].Key == b.Applications[0].Key || a.Applications[0].Instance == b.Applications[0].Instance {
		t.Fatal("reused ephemeral salt")
	}
	s.Dry = false
	if _, err := s.Run(""); err == nil {
		t.Fatal("accepted a persistent run without salt")
	}
}

func TestRegisteredTreesAndTargetOwnership(t *testing.T) {
	cfg := &config.Config{Collect: []string{"runtimes", "programs", "tools"}}
	l, inv, o := assemble(nil, &Result{Containers: ContainersNotCollected}, cfg, Stamp{})
	key := strings.Repeat("a", 64)
	pkg := strings.Repeat("b", 64)
	props := []bom.Property{{Name: "secmon:instance-key", Value: key}, {Name: "secmon:install-place", Value: "system"}}
	roots := []readers.Target{
		{Kind: "runtimes", ID: "runtimes", Status: "read", Components: []bom.Component{{Type: "application", Name: "php", Version: "8.3.2", BOMRef: "runtimes/" + key + "/php", Properties: append([]bom.Property(nil), props...)}}},
		{Kind: "java_archives", ID: "java_archives", Status: "read", Components: []bom.Component{{Type: "library", Group: "org.example", Name: "lib", Version: "1.2", BOMRef: "java_archives:" + key + "/org.example/lib@1.2", Purl: "pkg:maven/org.example/lib@1.2", Properties: []bom.Property{props[0]}}}},
		{Kind: "go_binaries", ID: "go_binaries", Status: "read", Components: []bom.Component{{Type: "application", Name: "private", BOMRef: "go_binaries/" + key, Properties: append([]bom.Property(nil), props...), Components: []bom.Component{{Type: "library", Name: "stdlib", Version: "1.26.0", BOMRef: "go_binaries/" + key + "/stdlib", Purl: "pkg:golang/stdlib@1.26.0", Properties: append([]bom.Property(nil), props...)}}}}},
		{Kind: "tools", ID: "tools", Status: "read", Components: []bom.Component{{Type: "application", Name: pkg, BOMRef: "npm/" + key + "/" + pkg, Properties: append([]bom.Property(nil), props...)}}},
		{Kind: "programs", ID: "programs", Status: "read", Components: []bom.Component{{Type: "application", Name: "daemon", BOMRef: "programs/" + key, Properties: append(append([]bom.Property(nil), props...), bom.Property{Name: "secmon:program-size", Value: "42"})}}},
	}
	retry, err := attachReaders(&l, &inv, roots, testPolicy(), readers.Place{Slot: identity.Host})
	if err != nil || retry || len(inv.Components) != 5 {
		t.Fatal(err)
	}
	if err := pack(&inv, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := validate(cfg, l, inv, o); err != nil {
		t.Fatal(err)
	}
	cfg.NoNames = true
	l.NoNames = true
	if _, err := validate(cfg, l, inv, o); err == nil {
		t.Fatal("unverified local program")
	}
	inv.Components[4].Name = "program"
	if _, err := validate(cfg, l, inv, o); err == nil {
		t.Fatal("unlisted Maven group accepted")
	}
	cfg.NoNames, l.NoNames = false, false
	if _, err := validate(cfg, l, inv, o); err != nil {
		t.Fatal(err)
	}
	inv.Components[2].Components[0].BOMRef = "go_binaries/" + pkg + "/stdlib"
	if _, err := validate(cfg, l, inv, o); err == nil {
		t.Fatal("detached module")
	}
}

func TestSlotProjectionAndVariants(t *testing.T) {
	cfg := &config.Config{Collect: []string{"containers"}}
	l, inv, o := assemble(nil, &Result{Containers: ContainersNotCollected}, cfg, Stamp{})
	key := identity.SlotKey(strings.Repeat("a", 64))
	image := identity.ImageKey(strings.Repeat("b", 64))
	slots := []containers.Slot{{Key: key, Images: []identity.ImageKey{image}, Count: 2, Name: "public/api", ImageLabel: "example/api:v2"}}
	gaps := []containers.Gap{}
	count := 2
	id := "container:" + string(key)
	row := readers.Target{ID: id + "/os-release", Kind: "os_release", Status: "read", Slot: key}
	c := bom.Component{Type: "operating-system", BOMRef: "os", Name: "debian", Version: "12"}
	variant := containers.Variant{Target: row.ID, Component: c, Count: 1}
	older := variant
	older.Component.Version = "11"
	report := containers.Report{
		List:     containers.Target{ID: "containers", Kind: "container_list", Status: "read", Generation: strings.Repeat("f", 32), Count: &count, Slots: &slots, Unassigned: &gaps},
		Slots:    []containers.Target{{ID: id, Kind: "container_slot", Status: "read", Prefix: id + "/"}},
		Contents: map[identity.SlotKey]containers.Contents{key: {Targets: []readers.Target{row}, Variants: []containers.Variant{variant, older}}},
	}
	if err := attachContainers(&inv, report); err != nil {
		t.Fatal(err)
	}
	if err := pack(&inv, nil); err != nil {
		t.Fatal(err)
	}
	f, err := validate(cfg, l, inv, o)
	if err != nil || len(f.Document.Components) != 2 {
		t.Fatal(err)
	}
	reject := func() {
		t.Helper()
		if _, err := validate(cfg, l, inv, o); err == nil {
			t.Fatal("hostile copy accepted")
		}
	}
	if slot := (*inv.Targets[0].Slots)[0]; slot.Name != "public/api" || slot.Image != "example/api:v2" {
		t.Fatal("missing names")
	}
	// The projection owns a copy, independent of the container search report.
	*inv.Targets[0].Count = 1
	reject()
	*inv.Targets[0].Count = 2
	inv.Targets[1].Status = "partial"
	reject()
	inv.Targets[1].Status = "read"
	inv.Targets[2].Generation = strings.Repeat("c", 32)
	reject()
	inv.Targets[2].Generation = ""
	inv.Components[0].Properties[0].Value = string(image)
	reject()
	inv.Components[0].Properties[0].Value = string(key)
	inv.Components[0].Name = "https://invalid.example"
	reject()
}

func TestContainerBudgetRetainsCompleteEnumeration(t *testing.T) {
	id := "container:" + strings.Repeat("a", 64)
	db := id + "/packages"
	targets := []detect.Target{
		{ID: "containers", Kind: "container_list", Status: "read"},
		{ID: id, Kind: "container_slot", RefPrefix: id + "/", Status: "read"},
		{ID: db, Kind: "package_database", RefPrefix: db + "/", Status: "read"},
	}
	inv := inventory{Targets: targets}
	chunk := strings.Repeat("x", 1<<20)
	for n := 0; n < 17; n++ {
		inv.Components = append(inv.Components, bom.Component{BOMRef: db + "/" + strconv.Itoa(n), Name: chunk})
	}
	if err := pack(&inv, nil); err != nil {
		t.Fatal(err)
	}
	if len(inv.Components) != 0 || targets[0].Status != "read" || targets[1].Status != "truncated" || targets[1].Skipped != 17 || targets[2].Skipped != 17 {
		t.Fatal(targets)
	}
}

func TestContainerDisplayIsOptionalAndRechecked(t *testing.T) {
	key := strings.Repeat("a", 64)
	count := 2
	slots := []detect.ContainerSlot{{Key: key, Count: 1, Images: []string{strings.Repeat("d", 64)}, Name: "example/api", Image: "docker.io/example/api:1.2"}}
	gaps := []detect.Unassigned{{ImageKey: strings.Repeat("b", 64), Count: 1, Reason: "identity_unknown", Image: "ghcr.io/example/service"}}
	check := func(hidden, want bool) {
		t.Helper()
		targets := map[string]detect.Target{
			"containers":       {ID: "containers", Kind: "container_list", Status: "read", Generation: strings.Repeat("c", 32), Count: &count, Slots: &slots, Unassigned: &gaps},
			"container:" + key: {Kind: "container_slot", Status: "read"},
		}
		if _, ok := checkEnumeration(&config.Config{NoNames: hidden}, targets); ok != want {
			t.Fatal(hidden, want)
		}
	}
	check(false, true)
	check(true, false)
	slots[0].Name = ""
	slots[0].Image = ""
	check(true, false)
	gaps[0].Image = ""
	check(true, true)
	for _, value := range []string{"registry.example:5000/api", "https://private.example", "user:secret@example/api", "/home/name/image", strings.Repeat("a", 201)} {
		slots[0].Image = value
		check(false, false)
	}
	slots[0].Image = ""
	slots[0].Name = "example/api"
	check(true, false)
	slots[0].Name = "x/../home"
	check(false, false)
}

func TestObservationTargetsAreNotInventory(t *testing.T) {
	_, _, obs := assemble(nil, &Result{}, &config.Config{}, Stamp{})
	targets := []readers.Target{{ID: "packages", Status: "read"}, {ID: "processes", Status: "partial", Skipped: 2}, {ID: "ports", Status: "read"}, {ID: "resources", Status: "unreadable", AccessReason: "mount_changed"}}
	kept, retry := splitObservations(targets, &obs)
	if !retry || len(kept) != 1 || kept[0].ID != "packages" || obs.Targets[0].Skipped != 2 || obs.Targets[1].Status != "not_collected" || obs.Targets[2].Status != "read" {
		t.Fatal(kept, retry, obs.Targets)
	}
}

func TestLateProcessUsesCollectionEnd(t *testing.T) {
	start := time.Date(2026, 12, 16, 10, 59, 59, 0, time.UTC)
	end := start.Add(3 * time.Second)
	for _, tc := range []struct {
		name            string
		sample, process time.Time
		ok              bool
	}{
		{"next minute", end, start.Add(time.Second), true},
		{"future start", end, start.Add(61 * time.Second), false},
		{"clock reversed", start.Add(-time.Second), start.Truncate(time.Minute), false},
		{"clock advanced", start.Add(time.Hour), start.Truncate(time.Minute), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, cfg := generation(t)
			store.Now = start
			first, budget, err := store.Begin(false, readers.NewBudget())
			if err != nil {
				t.Fatal(err)
			}
			before := budget.Usage().Started
			retry := Result{Reason: "mount_skipped", Retry: true, Containers: ContainersNotCollected}
			l, inv, obs := assemble(nil, &retry, cfg, Stamp{first.Generation, start})
			if err := store.publish(first, l, inv, obs, retry, budget); err != nil {
				t.Fatal(err)
			}
			a, remaining, err := store.Begin(true, readers.NewBudget())
			if err != nil || remaining == nil || !a.Second || !remaining.Usage().Started.Equal(before) {
				t.Fatal("lost budget", err)
			}
			result := Result{Containers: ContainersNotCollected}
			l, inv, obs = assemble(nil, &result, cfg, Stamp{})
			obs.Targets[0].Status = "read"
			obs.Processes = &observe.Processes{Groups: []observe.Group{{Name: "nginx", Owner: "root", Count: 1, OldestStart: tc.process.Format(time.RFC3339)}}}
			calls := 0
			scan := Scan{Config: cfg, Store: store, Attempt: a, Budget: remaining, Now: func() time.Time { calls++; return tc.sample }}
			_, err = scan.finish(l, inv, obs, result, testPolicy())
			if (err == nil) != tc.ok || calls != 1 || !remaining.Usage().Started.Equal(before) {
				t.Fatal("wrong collection time or budget", err, calls)
			}
			if !tc.ok {
				if _, err := store.Load(cfg); err == nil {
					t.Fatal("published rejected sample")
				}
				return
			}
			_, dir := Current(store.Dir)
			for _, name := range []string{listFile, inventoryFile, observationFile} {
				raw, err := os.ReadFile(filepath.Join(dir, name))
				var stamp Stamp
				if err != nil || json.Unmarshal(raw, &stamp) != nil || stamp != (Stamp{a.Generation, end}) {
					t.Fatal(name, stamp, err)
				}
			}
			store.Now = end.Add(-time.Nanosecond)
			if _, err := store.Load(cfg); err == nil {
				t.Fatal("future generation accepted")
			}
			store.Now = end.Add(15 * time.Minute)
			found, err := store.Load(cfg)
			if err != nil || found.Started != start || found.Observations.Processes == nil || found.Observations.Processes.Groups[0].OldestStart != tc.process.Format(time.RFC3339) {
				t.Fatal("lost original measurement", err)
			}
			store.Now = store.Now.Add(time.Nanosecond)
			if _, err := store.Load(cfg); !errors.Is(err, Stale) {
				t.Fatal("freshness extended", err)
			}
			if _, third, _ := store.Begin(true, readers.NewBudget()); third != nil {
				t.Fatal("third attempt")
			}
		})
	}
}
