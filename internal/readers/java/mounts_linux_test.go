package java_test

import (
	"bytes"
	"flag"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
)

// Opt-in only in an isolated synthetic image, with /srv/c2/app.jar and
// 2,000 tmpfs mounts prepared externally. Exercise the registry including
// its real mount and close verification rather than the test double.
var mountedJar = flag.Bool("c2-mounted-jar", false, "run in the dedicated mounted JAR test image")

func TestMountedJar(t *testing.T) {
	if !*mountedJar {
		t.Skip("requires the isolated mounted JAR test image")
	}
	cfg := config.Config{Collect: []string{"runtimes"}}
	names, err := cfg.Names(bytes.Repeat([]byte{7}, 32), nil)
	if err != nil {
		t.Fatal("names")
	}
	r, err := readers.New(&cfg, names, readers.NewBudget())
	if err != nil {
		t.Fatal("registry")
	}
	place := readers.Place{
		Slot:         identity.Host,
		LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" },
		Applications: []readers.Application{{Key: "synthetic", Dir: "/srv/c2"}},
	}
	start := time.Now()
	answers := r.Run(t.Context(), place)
	elapsed := time.Since(start)
	t.Logf("registry, 2000 entries on 2000 tmpfs mounts: %v", elapsed)
	for _, target := range answers {
		if target.ID == "java_archives:synthetic" {
			if target.Status != "read" || len(target.Components) != 1 ||
				target.Components[0].Purl != "pkg:maven/org.example/demo@1.2.3" || elapsed >= time.Second {
				t.Fatal("mounted archive", target.Status, len(target.Components))
			}
			return
		}
	}
	t.Fatal("no application archive target")
}
