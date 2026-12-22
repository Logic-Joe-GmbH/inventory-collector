package java_test

import (
	"archive/zip"
	"bytes"
	"flag"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

var javaLoad = flag.Bool("java-load", false, "measure a generated Boot sample and stored libraries in an isolated container")

func add(t *testing.T, w *zip.Writer, name string, data []byte) {
	t.Helper()
	f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
}

func registry(t *testing.T) (*readers.Registry, *readers.Budget) {
	cfg := config.Config{}
	names, err := cfg.Names(bytes.Repeat([]byte{7}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	b := readers.NewBudget()
	r, err := readers.New(&cfg, names, b)
	if err != nil {
		t.Fatal(err)
	}
	adapter := func(contract.Input) contract.Result { return contract.Result{Status: "absent"} }
	err = r.Bind(readers.Adapters{
		Containers: adapter, Processes: adapter, Resources: adapter, Ports: adapter,
		WordPress: adapter, Shopware: adapter,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r, b
}

func applications(dir string, n int) readers.Place {
	place := readers.Place{Slot: identity.Host, LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" }}
	// Distinct services, identical file. Each call opens its own root and
	// charges every actual read, while the probe needs one copy on disk.
	for i := range n {
		place.Applications = append(place.Applications, readers.Application{Key: "sample" + strconv.Itoa(i), Dir: dir})
	}
	return place
}

func TestJavaBudget(t *testing.T) {
	if !*javaLoad {
		t.Skip("requires Boot sample and isolated root")
	}
	boot := t.TempDir()
	data, err := os.ReadFile("../../../.cache/j2-boot.jar")
	if err != nil || os.WriteFile(boot+"/app.jar", data, 0600) != nil {
		t.Fatal("boot sample")
	}
	fat := t.TempDir()
	f, err := os.Create(fat + "/fat.jar")
	if err != nil {
		t.Fatal(err)
	}
	var inner bytes.Buffer
	w := zip.NewWriter(&inner)
	add(t, w, "META-INF/maven/org.example/fat/pom.properties", []byte("groupId=org.example\nartifactId=fat\nversion=1.0.0"))
	add(t, w, "data", make([]byte, 40<<20))
	if w.Close() != nil {
		t.Fatal("inner")
	}
	w = zip.NewWriter(f)
	for i := range 10 {
		add(t, w, "lib/"+strconv.Itoa(i)+".jar", inner.Bytes())
	}
	if w.Close() != nil || f.Close() != nil {
		t.Fatal("outer")
	}
	for _, tc := range []struct {
		dir, file string
		n, min    int
	}{{boot, "app", 1, 16}, {fat, "fat", 3, 10}, {boot, "app", 50, 16}} {
		r, b := registry(t)
		start := time.Now()
		results := r.Run(t.Context(), applications(tc.dir, tc.n))
		st, err := os.Stat(tc.dir + "/" + tc.file + ".jar")
		if err != nil {
			t.Fatal(err)
		}
		components, count, exhausted := 0, 0, 0
		later := map[string]string{}
		for _, x := range results {
			if strings.HasPrefix(x.ID, "java_archives:sample") {
				count++
				components += len(x.Components)
				if len(x.Components) < tc.min || tc.file == "fat" && x.Status != "read" {
					t.Errorf("incomplete %s %s %d", x.ID, x.Status, len(x.Components))
				}
			} else if count > 0 {
				later[x.Family] = x.Status
				if x.Reason == "budget_exhausted" {
					exhausted++
				}
			}
		}
		t.Logf("%dx%d components=%d bytes=%d elapsed=%v exhausted=%d later=%v", tc.n, st.Size(), components, b.Usage().Bytes, time.Since(start), exhausted, later)
		if b.Usage().Bytes > int64(tc.n)*(5<<20) {
			t.Error("excessive physical reads")
		}
		if count != tc.n || !b.Active() || exhausted != 0 || len(later) == 0 || r.Hung() {
			t.Error("registry budget")
		}
	}
}
