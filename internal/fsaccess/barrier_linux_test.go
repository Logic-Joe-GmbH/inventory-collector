package fsaccess

import (
	"strings"
	"testing"
)

func TestOpaqueMountRows(t *testing.T) {
	const base = "1 0 8:1 / / rw - ext4 root rw\n"
	const invalidPoint = "7 1 8:1 / /bad\\011name rw - ext4 block rw\n"
	const raw = base + "1177 2473 0:5 net:[4026534944] /run/docker/netns/demo rw - nsfs nsfs rw\n" +
		"1178 2473 0:5 mnt:[4026534945] /run/snapd/ns/demo rw - nsfs nsfs rw\n" +
		"1179 2473 0:5 net:[4026534946] /run/netns/cni-demo rw - nsfs nsfs rw\n" +
		"5 1 8:1 /gone//deleted /hidden rw - ext4 block rw\n" +
		"6 5 8:1 / /hidden/child rw - ext4 block rw\n" + invalidPoint
	tab, err := parseTable([]byte(raw))
	must(t, err)
	if len(tab.rows) != 7 || tab.at("/var/lib").ID != 1 {
		t.Fatal("lost row or unrelated path")
	}
	for _, p := range []string{"/run/docker/netns/demo", "/run/snapd/ns/demo", "/run/netns/cni-demo", "/hidden", "/hidden/child/file"} {
		if tab.at(p).ID != 0 {
			t.Fatal("usable opaque mount")
		}
	}
	stacked, err := parseTable([]byte(raw + "8 1 8:1 / /hidden rw - ext4 block rw\n"))
	must(t, err)
	if stacked.at("/hidden").ID != 0 {
		t.Fatal("looked through stack")
	}
	s := snapshot{}
	s.track("/hidden/child")
	if !s.affected(tab, stacked, false) {
		t.Fatal("lost change at opaque point")
	}
	for _, broken := range []string{raw + invalidPoint, raw[:len(raw)-1], strings.TrimPrefix(raw, base)} {
		if _, err := parseTable([]byte(broken)); err == nil {
			t.Fatal("unproved table")
		}
	}
}

func TestOpaqueRootBeforePathAccess(t *testing.T) {
	f := setup(t)
	for _, pid := range []int{1, 0} {
		f.tables[pid] += "3000000001 1 8:1 /gone//deleted /srv rw - ext4 block rw\n" +
			"3000000002 1 8:1 / /srv/nested rw - ext4 block rw\n"
	}
	r := f.host(t)
	f.events = nil
	_, err := r.StatFS("/srv/nested")
	want(t, err, ErrMountSkipped)
	for _, e := range f.events {
		if !strings.HasPrefix(e, "deny ") {
			t.Fatal("path reached behind invalid root")
		}
	}
}
