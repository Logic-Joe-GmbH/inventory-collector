package fsaccess

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func patchFixture(t *testing.T) (string, *os.File, patchTree, *[]string) {
	t.Helper()
	root := t.TempDir()
	must(t, os.MkdirAll(root+"/sys/kernel", 0755))
	f, err := os.Open(root)
	must(t, err)
	t.Cleanup(func() { must(t, f.Close()) })
	info, err := f.Stat()
	must(t, err)
	m := Mount{ID: 1, Root: "/", Point: "/sys", Type: "sysfs", Device: infoOf(info).Dev}
	var opened []string
	tree := patchTree{tab: table{points: map[string]Mount{"/sys": m}}, mount: func(f *os.File) (uint64, error) {
		opened = append(opened, f.Name())
		return 1, nil
	}}
	return root, f, tree, &opened
}

func TestLivepatchFixedScope(t *testing.T) {
	root, f, tree, opened := patchFixture(t)
	got, err := readPatches(f, tree)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatal("absent directory")
	}
	put(t, root+patchRoot+"/lp_2/enabled", "0\n")
	put(t, root+patchRoot+"/lp-1/enabled", "1")
	put(t, root+patchRoot+"/lp-1/BAIT", "BAIT")
	put(t, root+"/sys/kernel/BAIT/enabled", "BAIT")
	put(t, root+"/sys/devices/BAIT", "BAIT")
	*opened = nil
	got, err = readPatches(f, tree)
	if err != nil || !slices.Equal(got, []Livepatch{{"lp-1", true}, {"lp_2", false}}) ||
		!slices.Equal(*opened, []string{"sys", "kernel", "livepatch", "lp-1", "enabled", "lp_2", "enabled"}) {
		t.Fatalf("fixed scope: %v, %d opens, %d results", err, len(*opened), len(got))
	}
	for _, location := range []string{"/sys/kernel/BAIT", patchRoot, patchRoot + "/lp-1/enabled"} {
		if permitted(location, true) || permitted(location, false) {
			t.Fatal("general sysfs access")
		}
	}
}

func TestLivepatchRejectsLinksAndMounts(t *testing.T) {
	for _, link := range []string{patchRoot, patchRoot + "/lp", patchRoot + "/lp/enabled"} {
		root, f, tree, _ := patchFixture(t)
		put(t, root+"/sys/BAIT/enabled", "1\n")
		must(t, os.MkdirAll(root+link[:strings.LastIndex(link, "/")], 0755))
		must(t, os.Symlink(root+"/sys/BAIT", root+link))
		if got, err := readPatches(f, tree); err == nil || got != nil {
			t.Fatal("followed a link")
		}
	}
	root, f, tree, opened := patchFixture(t)
	put(t, root+patchRoot+"/lp/enabled", "1\n")
	m := tree.tab.at("/sys")
	m.Type = "tmpfs"
	tree.tab.points["/sys"] = m
	if _, err := readPatches(f, tree); err == nil || len(*opened) != 0 {
		t.Fatal("not sysfs")
	}
	m.Type, m.ID = "sysfs", 2
	tree.tab.points["/sys"] = m
	if _, err := readPatches(f, tree); err == nil {
		t.Fatal("wrong mount")
	}
}

func TestLivepatchBounds(t *testing.T) {
	root, f, tree, _ := patchFixture(t)
	for _, bad := range []string{"", "2", "10", "0\n1", strings.Repeat("1", 4096)} {
		put(t, root+patchRoot+"/lp_01/enabled", bad)
		if got, err := readPatches(f, tree); got != nil || err == nil {
			t.Fatal("invalid flag")
		}
	}
	put(t, root+patchRoot+"/lp_01/enabled", "1\n")
	put(t, root+patchRoot+"/"+strings.Repeat("a", 65)+"/enabled", "1")
	if _, err := readPatches(f, tree); !errors.Is(err, ErrDenied) {
		t.Fatalf("name limit: %v", err)
	}
	for i := 0; i < 63; i++ {
		put(t, fmt.Sprintf("%s%s/patch%d/enabled", root, patchRoot, i), "1")
	}
	if _, err := readPatches(f, tree); !errors.Is(err, ErrTooLarge) {
		t.Fatal("entry limit")
	}
}
