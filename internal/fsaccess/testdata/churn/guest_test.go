// Installed as a temporary test of application discovery in the isolated guest.
package discover

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
)

// The outer guest and fixture images are the only overlay stores here.
// The fixture controller supplies the PIDs, never any storage paths.
func pinFixtureRoot(pid int) (*fsaccess.Root, error) {
	policy := fsaccess.Policy{
		Allow:        func(p string) bool { return p == "/etc/os-release" || p == "/marker" },
		LocalOverlay: func(m fsaccess.Mount) bool { return m.Root == "/" },
	}
	load := func() ([]byte, error) {
		var b []byte
		for _, name := range []string{"stat", "cgroup", "mountinfo"} {
			raw, err := policy.ReadProc(pid, name, 4<<20)
			if err != nil {
				return nil, err
			}
			if name == "stat" {
				fields := strings.Fields(string(raw[bytes.LastIndexByte(raw, ')')+1:]))
				if len(fields) < 20 {
					return nil, fsaccess.ErrUnreadable
				}
				raw = []byte(fields[19])
			}
			b = append(b, raw...)
			b = append(b, 0)
		}
		return b, nil
	}
	start, err := load()
	if err != nil {
		return nil, err
	}
	policy.CheckProcess = func() error {
		current, err := load()
		if err != nil || !bytes.Equal(start, current) {
			return fsaccess.ErrChanged
		}
		return nil
	}
	return fsaccess.NewContainer(pid, policy, func(f fsaccess.FS) (bool, error) {
		data, err := fsaccess.ReadLimited(f, "/etc/os-release", 1024)
		return string(data) == "ID=fixture\n", err
	})
}

func TestGuestChurn(t *testing.T) {
	time.Local = time.UTC
	cfg := &config.Config{Collect: []string{"applications", "cms"}}
	salt := bytes.Repeat([]byte{7}, 32)
	names, err := cfg.Names(salt, nil)
	if err != nil {
		t.Fatal(err)
	}
	v := &searchView{budget: readers.NewBudget()}
	v.root, err = fsaccess.NewHost(fsaccess.Policy{
		LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" },
		Allow:        func(p string) bool { v.resolved = p; return v.opening == "" || p == v.opening },
	})
	if err != nil {
		t.Fatal("host initial", err)
	}
	if _, err := v.root.ReadDir("/var/lib"); err != nil {
		t.Fatal("host parent", err)
	}
	var stable []*fsaccess.Root
	var moving *fsaccess.Root
	for i, part := range strings.Split(os.Getenv("FIXTURE_PIDS"), ",") {
		pid, err := strconv.Atoi(part)
		if err != nil {
			t.Fatal("pid")
		}
		r, err := pinFixtureRoot(pid)
		if err != nil {
			t.Fatalf("pin %d: %v", i, err)
		}
		if i < 2 {
			stable = append(stable, r)
		} else {
			moving = r
		}
	}
	fmt.Println("PINNED")
	if _, err := fmt.Scanln(new(string)); err != nil {
		t.Fatal("start signal")
	}
	files := fsaccess.NewDiscovery(v)
	Allow(files, "")
	result := Find(files, Options{Names: names, IsPerson: func(uid uint32) bool { return uid >= 1000 }, Salt: salt})
	assemble(files, &result, cfg, Stamp{})
	done := make(chan error, 1)
	go func() { _, e := fmt.Scanln(new(string)); done <- e }()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	samples := 0
checking:
	for {
		select {
		case e := <-done:
			if e != nil {
				t.Fatal("completion signal")
			}
			break checking
		case <-ticker.C:
			if _, err := v.root.ReadDir("/var/lib"); err != nil {
				t.Fatal("parent", err)
			}
			for _, r := range stable {
				b, err := fsaccess.ReadLimited(r, "/marker", 32)
				if err != nil || string(b) != "verified\n" {
					t.Fatal("stable during churn", err)
				}
			}
			samples++
		}
	}
	if _, err := v.root.ReadDir("/var/lib"); err != nil {
		t.Fatal("host after", err)
	}
	if err = v.root.Close(); err != nil {
		t.Fatal("host close", err)
	}
	if v.failure != nil {
		t.Fatal("finder", v.failure)
	}
	if len(result.Applications) == 0 {
		t.Fatal("missing host example")
	}
	if len(stable) != 2 {
		t.Fatal("missing stable fixtures")
	}
	for _, r := range stable {
		b, err := fsaccess.ReadLimited(r, "/marker", 32)
		if err != nil || string(b) != "verified\n" {
			t.Fatal("stable read", err)
		}
		if err := r.Close(); err != nil {
			t.Fatal("stable close", err)
		}
	}
	lost := 0
	if moving != nil {
		b, err := fsaccess.ReadLimited(moving, "/marker", 32)
		if !errors.Is(err, fsaccess.ErrChanged) || len(b) != 0 || moving.Close() == nil {
			t.Fatal("accepted departed process")
		}
		lost++
	}
	stats := v.root.Stats()
	fmt.Printf("GUEST host=read stable=2 lost=%d tables=%d unrelated=%d samples=%d\n", lost, stats.MountInfo, stats.UnrelatedChanges, samples)
}
