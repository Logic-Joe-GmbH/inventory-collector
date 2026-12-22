package fsaccess

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

const churnBase = "1 0 8:1 / / ro - ext4 block ro\n"
const churnChild = "9 1 0:7 / /var/lib/docker/demo ro - overlay overlay ro\n"

func TestChurnScope(t *testing.T) {
	s := snapshot{}
	s.track("/")
	s.track("/var/lib")
	a, err := parseTable([]byte(churnBase))
	must(t, err)
	b, err := parseTable([]byte(churnBase + churnChild))
	must(t, err)
	if s.affected(a, b, false) || s.affected(b, a, false) {
		t.Fatal("foreign descendant invalidated parent")
	}
	s.track("/var/lib/docker/demo/file")
	if !s.affected(a, b, false) || !s.affected(b, a, false) {
		t.Fatal("missed ancestor after reading root directory")
	}
	stacked, err := parseTable([]byte(churnBase + churnChild + strings.Replace(churnChild, "9 1", "10 1", 1)))
	must(t, err)
	if !s.affected(b, stacked, false) || !s.affected(stacked, b, false) {
		t.Fatal("missed stacked layer")
	}
	replaced, err := parseTable([]byte(strings.Replace(churnBase, "block", "other", 1)))
	must(t, err)
	if !(&snapshot{}).affected(a, replaced, false) {
		t.Fatal("missed root replacement")
	}
	for i := range 4097 {
		s.track(fmt.Sprintf("/x/%d", i))
	}
	if !s.affected(a, b, false) {
		t.Fatal("lost earlier proof after scope bound")
	}
}

func TestChurnOvermount(t *testing.T) {
	for _, pid := range []int{1, 0} {
		for _, kind := range []string{"autofs", "nfs4", "tmpfs"} {
			f := setup(t)
			p := f.dir + "/file"
			put(t, p, "BAIT")
			r := f.host(t)
			file, err := r.Open(p)
			must(t, err)
			f.tables[pid] += "4000000000 1 0:33 / " + p + " rw - " + kind + " other rw\n"
			f.events = nil
			b, err := io.ReadAll(file)
			want(t, err, ErrMountChanged)
			if len(b) != 0 || len(f.events) != 0 {
				t.Fatal("accessed overmounted file")
			}
			want(t, file.Close(), ErrMountChanged)
			want(t, r.Check(), ErrMountChanged)
		}
	}
}

func TestChurnDescendant(t *testing.T) {
	for _, kind := range []string{"autofs", "nfs4", "nsfs"} {
		f := setup(t)
		put(t, f.dir+"/sibling", "ok")
		r := f.host(t)
		_, err := r.ReadDir(f.dir)
		must(t, err)
		root := "/"
		if kind == "nsfs" {
			root = "net:[4026532101]"
		}
		child := f.dir + "/hidden"
		for _, pid := range []int{1, 0} {
			f.tables[pid] += "4000000000 1 0:33 " + root + " " + child + " rw - " + kind + " other rw\n"
		}
		read(t, r, f.dir+"/sibling", "ok")
		f.events = nil
		_, err = r.StatFS(child)
		want(t, err, ErrMountSkipped)
		for _, event := range f.events {
			if strings.Contains(event, child) && event != "deny "+child {
				t.Fatal("touched blocked descendant")
			}
		}
		must(t, r.Check())
	}
}

func TestChurnBracket(t *testing.T) {
	for _, pid := range []int{0, 42} {
		var order []int
		s := snapshot{pid: pid}
		s.load = func(n int) ([]byte, error) {
			order = append(order, n)
			if n == 42 {
				return []byte("3 0 8:2 / / ro - ext4 block ro\n"), nil
			}
			base := churnBase + "2 1 8:2 / /srv/image ro - ext4 block ro\n"
			if n == 1 && len(order) > 1 {
				return []byte(base + churnChild), nil
			}
			return []byte(base), nil
		}
		must(t, s.refresh(true))
		seq := []int{1, 0, 1}
		if pid != 0 {
			seq = []int{1, 0, 42, 0, 1}
		}
		if !slices.Equal(order, seq) || s.host.at("/var/lib/docker/demo").ID != 9 {
			t.Fatal("did not adopt unrelated change in one bracket", order)
		}
	}
}

func TestChurnIncomplete(t *testing.T) {
	for _, fail := range []string{"half", "io", "unstable", "descriptors", "transient", "slow"} {
		t.Run(fail, func(t *testing.T) {
			s := snapshot{load: func(int) ([]byte, error) { return []byte(churnBase), nil }}
			must(t, s.refresh(true))
			s.track("/var/lib")
			s.all = fail == "unstable" // a disk inventory requires the whole table
			n := 0
			s.load = func(pid int) ([]byte, error) {
				n++
				if pid == 1 {
					if fail == "unstable" && n%3 == 0 {
						return []byte(churnBase), nil
					}
					return []byte(churnBase + churnChild), nil
				}
				switch fail {
				case "half":
					return []byte(churnBase + "2 1 0:3 / /var"), nil
				case "io":
					return nil, io.ErrUnexpectedEOF
				case "descriptors":
					return nil, ErrDescriptors
				case "slow":
					time.Sleep(mountRetryWindow + time.Millisecond)
					return nil, ErrUnreadable
				case "transient":
					if n == 2 {
						return nil, io.ErrUnexpectedEOF
					}
				}
				return []byte(churnBase), nil
			}
			start := time.Now()
			err := s.refresh(false)
			t.Logf("RETRY kind=%s reads=%d elapsed_us=%d", fail, n, time.Since(start).Microseconds())
			if fail == "transient" {
				must(t, err)
				if n != 5 || s.stats.UnrelatedChanges != 1 {
					t.Fatal("did not recover exactly once")
				}
				return
			}
			if fail == "descriptors" {
				want(t, err, ErrDescriptors)
			} else if fail == "io" || fail == "slow" || fail == "half" {
				want(t, err, ErrUnreadable)
			} else {
				want(t, err, ErrMountChanged)
			}
			if n > 3*maxMountAttempts || (fail == "slow" || fail == "descriptors") && n != 2 ||
				!bytes.Equal(s.host.raw, []byte(churnBase)) || s.stats.UnrelatedChanges != 0 {
				t.Fatal("partial publication or unbounded retry", n)
			}
		})
	}
}

func TestChurnTransientAncestor(t *testing.T) {
	s := snapshot{load: func(int) ([]byte, error) { return []byte(churnBase), nil }}
	must(t, s.refresh(true))
	s.track("/var/lib/docker/demo/file")
	n := 0
	s.load = func(pid int) ([]byte, error) {
		n++
		if n == 3 {
			return []byte(churnBase + churnChild), nil
		}
		return []byte(churnBase), nil
	}
	if err := s.refresh(false); !errors.Is(err, ErrMountChanged) || n != 3 {
		t.Fatal("retried away observed ancestor replacement")
	}
}
