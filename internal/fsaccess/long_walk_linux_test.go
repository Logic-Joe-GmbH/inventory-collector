package fsaccess

import (
	"fmt"
	"strings"
	"testing"
)

func TestMountScopePrefixes(t *testing.T) {
	// Both paths are 4095 bytes. One has 2047 components, the other
	// includes 255-byte names and a final multibyte component.
	deep := strings.Repeat("/d", 2046) + "/xy"
	wide := "/" + strings.Repeat("x", 255)
	long := strings.Repeat(wide, 15) + "/" + strings.Repeat("ä", 127)
	if len(deep) != maxPath || len(long) != maxPath || !validPath(deep) || !validPath(long) {
		t.Fatal("invalid boundary fixture")
	}
	var s snapshot
	s.track(deep)
	s.track(long)
	s.track("/a/bc/leaf")
	check := func(t *testing.T) {
		t.Helper()
		if s.all {
			t.Fatal("valid path escalated to whole-table comparison")
		}
		for _, point := range []string{
			"/", "/d", deep[:2048], deep[:4092], deep, wide, long[:3840], long, "/a", "/a/bc", "/a/bc/leaf",
		} {
			if !s.tracked(point) {
				t.Fatalf("missed prefix of length %d", len(point))
			}
		}
		for _, point := range []string{
			"/ab/c", "/a/b", "/a/bc/leaf/child", "/a/bc/leaves", deep[:4094], wide[:255], wide[:255] + "y",
			// Same endings under other ancestors. The dense filter can
			// have false positives, so this check is specific to these paths.
			"/zz/bc", "/zz/leaf", "/zz/bc/leaf", "/zz/" + strings.Repeat("ä", 127),
		} {
			if s.tracked(point) {
				t.Errorf("unrelated path of length %d", len(point))
			}
		}
	}
	if s.dense != nil {
		t.Fatal("expected exact scope")
	}
	t.Run("exact", check)
	for i := range 4097 {
		s.track(fmt.Sprintf("/fill/%d", i))
	}
	if s.dense == nil || s.scopes != nil {
		t.Fatal("expected dense scope")
	}
	t.Run("migrated", check)
	s.track("/other/bc/leaf")
	for _, point := range []string{"/a/bc", "/other/bc", deep[:4092], long, "/other/b", "/a/bc/leaf/child"} {
		before, err := parseTable([]byte(churnBase + "2 1 8:2 / " + point + " ro - ext4 block ro\n"))
		must(t, err)
		after, err := parseTable([]byte(churnBase + "2 1 8:3 / " + point + " ro - ext4 block ro\n"))
		must(t, err)
		relevant := point != "/other/b" && point != "/a/bc/leaf/child"
		if s.affected(before, after, false) != relevant || s.affected(after, before, false) != relevant {
			t.Fatalf("wrong replacement decision for length %d", len(point))
		}
	}
}

func TestMountScopeComponentLimit(t *testing.T) {
	name := strings.Repeat("x", 256)
	p := "/srv/" + name
	if validName(name) || validPath(p) || validPath(strings.Repeat("/x", 2048)) {
		t.Fatal("oversized name or path accepted")
	}
	var s snapshot
	if !s.tracked(p) {
		t.Fatal("unrepresentable point treated as unrelated")
	}
	s.track(p)
	if !s.all || !s.tracked("/other") {
		t.Fatal("relied on truncated scope")
	}
}

// Real descriptors in the isolated test directory. Only the mount tables
// supplied to the walk are varied. Count reads, not elapsed time.
func TestLongMountWalk(t *testing.T) {
	const steps = 6000
	f := setup(t)
	f.policy.Trace = nil
	name := func(i int) string { return fmt.Sprintf("%s/item-%05d", f.dir, i) }
	for i := range steps {
		put(t, name(i), "ok")
	}
	for _, mode := range []string{"stable", "between", "bracket"} {
		t.Run(mode, func(t *testing.T) {
			var reads, changes, hosts, step int
			active := false
			previous := false
			load := func(pid int) ([]byte, error) {
				reads++
				if pid != 1 {
					return f.load(pid)
				}
				hosts++
				foreign := active && (mode == "between" && step%2 == 0 || mode == "bracket" && hosts%2 == 0)
				if previous != foreign {
					changes++
					previous = foreign
				}
				if foreign {
					return []byte(f.tables[1] + churnChild), nil
				}
				return f.load(1)
			}
			r, err := newRoot(0, f.policy, nil, load)
			must(t, err)
			defer func() {
				t.Logf("WALK mode=%s steps=%d tables=%d changed_rows=%d unrelated=%d", mode, step, reads, changes, r.Stats().UnrelatedChanges)
				if r.anchor != nil {
					r.Close()
				}
			}()
			active = true
			for ; step < steps; step++ {
				info, err := r.Stat(name(step))
				must(t, err)
				if info.Size != 2 || r.opened != 0 {
					t.Fatal("wrong file or unclosed handle")
				}
			}
			must(t, r.Close())
			if int(r.Stats().MountInfo) != reads || reads != 3*(hosts/2) || hosts%2 != 0 {
				t.Fatal("incomplete bracket or incorrect accounting")
			}
			if mode == "stable" {
				if changes != 0 || r.Stats().UnrelatedChanges != 0 {
					t.Fatal("invented change")
				}
			} else if changes < steps || r.Stats().UnrelatedChanges < steps {
				t.Fatal("insufficient churn")
			}
		})
	}
}

func TestLongMountChange(t *testing.T) {
	for _, point := range []string{"/", "/srv", "/srv/0", "/srv/0/file", "/srv/5999", "/srv/11999/file"} {
		for _, at := range []int{1, 2, 3} {
			r := &Root{}
			r.load = func(int) ([]byte, error) { return []byte(churnBase), nil }
			must(t, r.refresh(true))
			for i := range 12000 {
				r.track(fmt.Sprintf("/srv/%d/file", i))
			}
			n := 0
			r.load = func(int) ([]byte, error) {
				n++
				if n == at {
					if point == "/" {
						return []byte(strings.Replace(churnBase, "block", "other", 1)), nil
					}
					return []byte(churnBase + "2 1 8:1 / /not-related ro - ext4 block ro\n" +
						"3 1 8:1 /replacement " + point + " ro - ext4 block ro\n"), nil
				}
				return []byte(churnBase), nil
			}
			want(t, r.current(), ErrMountChanged)
			want(t, r.current(), ErrMountChanged)
			if n != at || r.Stats().MountInfo != uint64(3+at) || r.Stats().UnrelatedChanges != 0 {
				t.Fatal("retried or committed relevant change")
			}
			t.Logf("RELEVANT steps=12000 position=%d tables=%d first_failure=1", at, r.Stats().MountInfo)
		}
	}
}

func TestLongMountBoundary(t *testing.T) {
	f := setup(t)
	p := f.dir + "/file"
	put(t, p, "checked")
	r := f.host(t)
	for i := range 6000 {
		r.track(fmt.Sprintf("/opt/%d", i))
	}
	// The last host observation introduces a mount outside all used paths.
	// Keep it for the first descent there, without touching the hidden file.
	n := 0
	r.load = func(pid int) ([]byte, error) {
		n++
		if n == 3 {
			f.tables[1] += "2 1 8:9 / " + p + " rw - autofs block rw\n"
		}
		return f.load(pid)
	}
	must(t, r.Check())
	f.events = nil
	_, err := r.Open(p)
	want(t, err, ErrMountSkipped)
	for _, e := range f.events {
		if strings.Contains(e, p) && e != "deny "+p {
			t.Fatal("crossed new mount")
		}
	}
}

func TestLongMountHandoff(t *testing.T) {
	f := setup(t)
	p := f.dir + "/file"
	put(t, p, "checked")
	r := f.host(t)
	value, err := WithFile(r, p, func(file File) (string, error) {
		var buf [7]byte
		_, err := file.ReadAt(buf[:], 0)
		must(t, err)
		for i := range 6000 {
			r.track(fmt.Sprintf("/srv/%d", i))
		}
		f.tables[0] += "4000000000 1 8:2 / " + p + " ro - ext4 other ro\n"
		return string(buf[:]), nil
	})
	want(t, err, ErrMountChanged)
	if value != "" {
		t.Fatal("published despite a changed mount")
	}
}

func TestLongMountFirst(t *testing.T) {
	const base = churnBase + "2 1 8:2 / /srv/image ro - ext4 block ro\n"
	for _, mode := range []string{"host", "private", "alias", "root", "incomplete"} {
		n := 0
		r := &Root{snapshot: snapshot{pid: 42}}
		r.load = func(pid int) ([]byte, error) {
			n++
			switch {
			case pid == 42:
				return []byte("3 0 8:2 / / ro - ext4 block ro\n"), nil
			case mode == "private" && n == 4, mode == "host" && n == 5:
				return []byte(base + "4 1 8:1 / /srv ro - ext4 block ro\n"), nil
			case mode == "alias" && n == 5:
				return []byte(base + "4 1 8:2 / /srv/alias ro - ext4 block ro\n"), nil
			case mode == "root" && n == 5:
				return []byte(strings.Replace(base, "block", "other", 1)), nil
			case mode == "incomplete" && n == 5:
				return []byte(base + "4 1 8:1 / /srv"), nil
			}
			return []byte(base), nil
		}
		wantErr := ErrMountChanged
		if mode == "incomplete" {
			wantErr = ErrUnreadable
		}
		want(t, r.refresh(true), wantErr)
		if n > 5 || len(r.host.raw) != 0 || len(r.self.raw) != 0 || len(r.process.raw) != 0 {
			t.Fatal("retried or published uncertain initial mapping")
		}
	}
}

func TestLongMountPlaces(t *testing.T) {
	const host = churnBase + "2 1 8:2 / /srv/image ro - ext4 image ro\n"
	const process = "3 0 8:2 / / ro - ext4 image ro\n"
	const alias = "4 1 8:2 / /srv/alias ro - ext4 image ro\n"
	const places, steps = 20, 300
	var reads, foreign, relevant int
	for i := range places {
		r := &Root{snapshot: snapshot{pid: 42}, policy: testPolicy()}
		mode, n := "stable", 0
		r.load = func(pid int) ([]byte, error) {
			reads++
			n++
			switch pid {
			case 42:
				if mode == "process" {
					return []byte(process + churnChild), nil
				}
				return []byte(process), nil
			case 1:
				if mode == "alias" && n == 1 {
					return []byte(host + alias), nil
				}
				if mode == "foreign" && n%5 == 0 {
					return []byte(host + churnChild), nil
				}
			}
			return []byte(host), nil
		}
		must(t, r.refresh(true))
		m := r.process.at("/")
		base, err := r.source(m)
		must(t, err)
		r.track(base)
		r.sources = map[Mount]string{m: base}
		mode = "foreign"
		for j := range steps {
			r.track(fmt.Sprintf("%s/item-%d", base, j))
			must(t, r.current())
		}
		foreign += int(r.Stats().UnrelatedChanges)
		n = 0
		mode, stop := "alias", 1
		if i%2 == 1 {
			mode, stop = "process", 3
		}
		want(t, r.current(), ErrMountChanged)
		mode = "stable"
		want(t, r.current(), ErrMountChanged)
		if n != stop {
			t.Fatal("lost transient source ambiguity or process change")
		}
		relevant++
	}
	t.Logf("PLACES slots=%d steps=%d tables=%d unrelated=%d relevant=%d", places, places*steps, reads, foreign, relevant)
	if reads != places*((steps+1)*5+2) || foreign != places*steps || relevant != places {
		t.Fatal("incorrect accounting")
	}
}
