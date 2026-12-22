package discover

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/java"
)

type javaFiles struct {
	*toolInputs
	ino uint64
}

type javaFile struct {
	jsFile
	ino uint64
}

func (f javaFile) Info() fsaccess.Info {
	return fsaccess.Info{Dev: 1, Ino: f.ino, Size: f.Size(), Nlink: 1}
}

func (v *javaFiles) WithFile(p string, _ contract.Limits, read func(contract.File) error) error {
	data, ok := v.files[p]
	if !ok {
		return contract.ErrNotExist
	}
	v.ino++
	return read(javaFile{jsFile{errorFile{Reader: bytes.NewReader([]byte(data))}, p}, v.ino})
}

func javaJar(t *testing.T, pairs ...string) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i := 0; i < len(pairs); i += 2 {
		entry, err := w.Create(pairs[i])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(pairs[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func javaGeneration(t *testing.T, files *javaFiles, hidden bool) Found {
	t.Helper()
	cfg := &config.Config{NoNames: hidden, Collect: []string{"runtimes"}}
	names, err := cfg.Names(bytes.Repeat([]byte{1}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	files.names = names
	place := readers.Place{Slot: identity.Host, Applications: []readers.Application{{Key: "app", Dir: "/app"}}}
	spec := java.Slot()
	r := spec.Read(contract.Input{Slot: place.Slot, Names: names, Application: "/app", Files: files, Budget: &errorView{}})
	row := readers.Target{Slot: place.Slot, Family: spec.Family, Kind: spec.Kind, ID: "java_archives:app",
		Status: r.Status, Reason: r.Reason, Skipped: r.Skipped, Components: r.Components, JavaTrees: r.JavaTrees}
	return decodeJava(t, cfg, names, place, row)
}

func decodeJava(t *testing.T, cfg *config.Config, names *identity.Policy, place readers.Place, row readers.Target) Found {
	t.Helper()
	stamp := Stamp{Generation: "gen-0123456789abcdef", Collected: time.Unix(1800000000, 0).UTC()}
	l, inv, obs := assemble(nil, &Result{Containers: ContainersNotCollected}, cfg, stamp)
	l.KeyID = names.KeyID()
	if retry, err := attachReaders(&l, &inv, []readers.Target{row}, names, place); err != nil || retry {
		t.Fatal("Java projection", err)
	}
	if err := pack(&inv, nil); err != nil {
		t.Fatal(err)
	}
	encode := func(value any) []byte {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	ib, ob := encode(inv), encode(obs)
	l.Inventory, l.Observations = ref(ib), ref(ob)
	got, err := (Store{Now: stamp.Collected}).decode(cfg, stamp.Generation, encode(l), ib, ob)
	if err != nil {
		t.Fatal("Java generation rejected", err)
	}
	return got
}

const javaManifest = "META-INF/MANIFEST.MF"
const javaBundle = "Bundle-SymbolicName: reactive-streams\nBundle-Version: 1.0.4\n"

func javaLibrary(t *testing.T, name string) string {
	return javaJar(t, "META-INF/maven/test.group/"+name+"/pom.properties",
		"groupId=test.group\nartifactId="+name+"\nversion=1.0.4\n")
}

func TestJavaGapNeighbor(t *testing.T) {
	const file = "org.reactivestreams.reactive-streams-1.0.4.jar"
	reactive := javaJar(t, javaManifest, javaBundle,
		"META-INF/maven/org.reactivestreams/reactive-streams/pom.properties",
		"groupId=org.reactivestreams\nartifactId=reactive-streams\nversion=1.0.4\n")
	for _, hidden := range []bool{false, true} {
		v := &javaFiles{toolInputs: &toolInputs{
			dirs:  map[string][]string{"/app": {file, "neighbor.jar"}},
			files: map[string]string{"/app/" + file: reactive, "/app/neighbor.jar": javaLibrary(t, "neighbor")},
		}}
		base := javaGeneration(t, v, hidden)
		key, err := v.names.Instance("java", identity.Host, "/app/"+file)
		if err != nil || len(base.Targets) != 2 || len(base.Document.Components) != 2 {
			t.Fatal("baseline")
		}
		id := "java_archives:" + string(key)
		var other string
		for _, row := range base.Targets {
			if row.Status != "read" || row.Skipped != 0 {
				t.Fatal("incomplete baseline")
			}
			if row.ID != id {
				other = row.ID
			}
		}
		if other == "" || base.Targets[0].ID != id && base.Targets[1].ID != id {
			t.Fatal("baseline address")
		}
		v.files["/app/"+file] = javaJar(t, javaManifest, javaBundle)
		gap := javaGeneration(t, v, hidden)
		if len(gap.Targets) == 0 {
			t.Fatal("no targets")
		}
		if len(gap.Targets) != 2 {
			t.Fatalf("Java gap lost its archive address: targets=%d neighbor=%s", len(gap.Targets), gap.Targets[0].Status)
		}
		for _, row := range gap.Targets {
			switch row.ID {
			case id:
				if row.Status != "partial" || row.Skipped != 1 {
					t.Fatal("missing coordinate not counted once")
				}
			case other:
				if row.Status != "read" || row.Skipped != 0 || len(row.Reasons) != 0 {
					t.Fatal("neighbor held back")
				}
			default:
				t.Fatal("invented identity")
			}
		}
		roots := gap.Document.Components
		if len(roots) != 1 || !strings.HasPrefix(roots[0].BOMRef, other+"/") || (roots[0].Name == "private") != hidden {
			t.Fatal("unexpected archive payload")
		}
	}
}

func TestJavaGapTree(t *testing.T) {
	gap := javaJar(t, javaManifest, javaBundle)
	const kid = "WEB-INF/lib/known.jar"
	known := javaLibrary(t, "known")
	for _, tc := range []struct {
		name, data, reason string
		roots              int
	}{
		{"missing child", javaJar(t, kid, known, "lib/bad.jar", gap), "", 2},
		{"manifest hint", javaJar(t, javaManifest, "Implementation-Title: hint\nImplementation-Version: 1.0\n"), "", 2},
		{"ambiguous owner", javaJar(t, kid, known,
			"META-INF/maven/test.group/one/pom.properties", "groupId=test.group\nartifactId=one\nversion=1.0\n",
			"META-INF/maven/test.group/two/pom.properties", "groupId=test.group\nartifactId=two\nversion=1.0\n"), "identity_unknown", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, hidden := range []bool{false, true} {
				v := &javaFiles{toolInputs: &toolInputs{
					dirs:  map[string][]string{"/app": {"tree.war", "ok.jar"}},
					files: map[string]string{"/app/tree.war": tc.data, "/app/ok.jar": known},
				}}
				got := javaGeneration(t, v, hidden)
				parent, _ := v.names.Instance("java", identity.Host, "/app/tree.war")
				child, _ := v.names.Instance("java", identity.Host, "/app/tree.war", kid)
				other, _ := v.names.Instance("java", identity.Host, "/app/ok.jar")
				want := 3
				if tc.name == "manifest hint" {
					want = 2
				}
				if len(got.Targets) != want || len(got.Document.Components) != tc.roots {
					t.Fatal("wrong tree shape")
				}
				for _, row := range got.Targets {
					status, skipped, reason := "partial", 0, ""
					switch row.ID {
					case "java_archives:" + string(parent):
						skipped, reason = 1, tc.reason
					case "java_archives:" + string(child):
						if want == 2 {
							t.Fatal("unexpected child")
						}
					case "java_archives:" + string(other):
						status = "read"
					default:
						t.Fatal("unexpected archive")
					}
					if row.Status != status || row.Skipped != skipped || strings.Join(row.Reasons, ",") != reason {
						t.Fatal("wrong tree coverage")
					}
				}
			}
		})
	}
}

func TestJavaGapEmpty(t *testing.T) {
	v := &javaFiles{toolInputs: &toolInputs{
		dirs:  map[string][]string{"/app": {"one.jar"}},
		files: map[string]string{"/app/one.jar": javaJar(t, javaManifest, javaBundle)},
	}}
	for _, hidden := range []bool{false, true} {
		got := javaGeneration(t, v, hidden)
		key, _ := v.names.Instance("java", identity.Host, "/app/one.jar")
		if len(got.Targets) != 1 || got.Targets[0].ID != "java_archives:"+string(key) ||
			got.Targets[0].Status != "partial" || got.Targets[0].Skipped != 1 || len(got.Document.Components) != 0 {
			t.Fatal("unbound or duplicated gap")
		}
	}
}

func TestJavaGapFallback(t *testing.T) {
	v := &javaFiles{toolInputs: &toolInputs{
		dirs:  map[string][]string{"/app": {"lost.jar", "ok.jar", "other.jar"}},
		files: map[string]string{"/app/lost.jar": javaJar(t, javaManifest, javaBundle), "/app/ok.jar": javaLibrary(t, "ok")},
	}}
	for _, tc := range []struct {
		name, data, status string
		skipped            int
	}{
		{"vanished", "", "partial", 1},
		{"invalid ZIP", "broken", "partial", 2},
		{"compression limit", javaJar(t, javaManifest, strings.Repeat("x", 65537)), "truncated", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.data != "" {
				v.files["/app/other.jar"] = tc.data
			}
			got := javaGeneration(t, v, false)
			key, _ := v.names.Instance("java", identity.Host, "/app/ok.jar")
			if len(got.Targets) != 1 || got.Targets[0].ID != "java_archives:"+string(key) ||
				got.Targets[0].Status != tc.status || got.Targets[0].Skipped != tc.skipped {
				t.Fatal("incomplete search promoted or new address emitted")
			}
		})
	}
}

// Include rows added after the application, as with the container list.
// No extra address may collide or exceed either envelope limit.
func TestJavaGapBounds(t *testing.T) {
	const prefix = "java_archives:"
	ok := identity.InstanceKey(strings.Repeat("a", 64))
	lost := identity.InstanceKey(strings.Repeat("b", 64))
	trees := contract.JavaTrees{ok: {Root: ok}, lost: {Root: lost, Skipped: 1}}
	for _, tc := range []struct {
		name        string
		count, room int
		split       bool
	}{
		{"fits", 9999, readers.MaxInventory, true},
		{"full", 10000, readers.MaxInventory, false},
		{"size", 1, 1, false},
		{"overlap", 2, readers.MaxInventory, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := inventory{Targets: make([]detect.Target, tc.count), javaRuns: []javaRun{{0, 1, trees}}}
			inv.Targets[0] = detect.Target{ID: prefix + string(ok), Kind: "java_archives", RefPrefix: prefix + string(ok) + "/", Status: "partial", Skipped: 1}
			for i := 1; i < tc.count; i++ {
				id := fmt.Sprintf("%s%064x", prefix, i)
				inv.Targets[i] = detect.Target{ID: id, Kind: "java_archives", RefPrefix: id + "/", Status: "read"}
			}
			if tc.name == "overlap" {
				inv.Targets[1] = javaTarget(lost, &contract.JavaTree{Root: lost})
			}
			if tc.room < readers.MaxInventory {
				inv.scopeJava(tc.room)
			} else if err := pack(&inv, nil); err != nil {
				t.Fatal(err)
			}
			if tc.split {
				if len(inv.Targets) != 10000 || inv.Targets[0].Status != "read" || inv.Targets[9999].ID != prefix+string(lost) {
					t.Fatal("last target not usable")
				}
			} else if len(inv.Targets) != tc.count || inv.Targets[0].Status != "partial" || inv.Targets[0].Skipped != 1 {
				t.Fatal("lost conservative coverage")
			}
		})
	}
}
