package fsaccess

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// Use the same tables, real pinned file and descriptor checks on both
// revisions. The loader copies a synthetic mountinfo instead of reading proc.
func TestMountOpenCost(t *testing.T) {
	if testing.Short() {
		t.Skip("measurement")
	}
	for _, size := range []int{20, 200, 2000} {
		f := setup(t)
		put(t, f.dir+"/file", "x")
		f.policy.Trace = nil
		var rows strings.Builder
		for i := 1; i < size; i++ {
			fmt.Fprintf(&rows, "%d 1 8:2 / /var/lib/example/%d rw - ext4 block rw\n", 2000000+i, i)
		}
		for _, pid := range []int{0, 1} {
			f.tables[pid] += rows.String()
		}
		bytes := 0
		load := func(pid int) ([]byte, error) {
			b, err := f.load(pid)
			bytes += len(b)
			return b, err
		}
		r, err := newRoot(0, f.policy, nil, load)
		must(t, err)
		before := r.Stats().MountInfo
		bytes = 0
		var times []time.Duration
		for range 31 {
			start := time.Now()
			file, err := r.Open(f.dir + "/file")
			must(t, err)
			n, err := io.Copy(io.Discard, file)
			must(t, err)
			must(t, file.Close())
			if n != 1 {
				t.Fatal("incomplete")
			}
			times = append(times, time.Since(start))
		}
		slices.Sort(times)
		t.Logf("COST mounts=%d reads=%d bytes=%d median_us=%d p95_us=%d", size, (r.Stats().MountInfo-before)/31, bytes/31, times[15].Microseconds(), times[29].Microseconds())
		must(t, r.Close())
	}
}
