package readers

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type accountRoot struct {
	fakeRoot
	err error
}

func (a accountRoot) ContainerPasswd() ([]byte, error) {
	return []byte("fixture"), a.err
}

type accountSource interface{ ContainerPasswd() ([]byte, error) }

func TestConcurrentAccessAfterRun(t *testing.T) {
	r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
		if _, ok := in.Files.(accountSource); ok {
			panic("ordinary reader has account access")
		}
		return success(in)
	})
	var roots atomic.Int32
	r.open = func(p Place, v *view) (root, error) {
		roots.Add(1)
		return &accountRoot{}, nil
	}
	p := Place{Slot: stringsSlot(), PID: 9}
	if got := r.Run(t.Context(), p); got[0].Status != "read" {
		t.Fatal(got)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ready := make(chan contract.Input, 2)
	release := make(chan struct{})
	done := make(chan error, 2)
	check := func(in contract.Input) error {
		ready <- in
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
		}
		account, ok := in.Files.(accountSource)
		if ok != (in.Slot == p.Slot) {
			return errors.New("wrong capability")
		}
		if ok {
			data, err := account.ContainerPasswd()
			if err != nil || string(data) != "fixture" {
				return errors.New("bad projection")
			}
			in.Budget.Release(int64(len(data)))
		}
		return nil
	}
	go func() { done <- r.WithHost(ctx, check) }()
	go func() { done <- r.WithPlace(ctx, p, check) }()
	var inputs []contract.Input
	for range 2 {
		select {
		case in := <-ready:
			inputs = append(inputs, in)
			if in.Now != r.budget.Usage().Started.UTC() || in.Names != r.names || !in.Budget.Active() {
				t.Fatal("wrong search")
			}
		case <-ctx.Done():
			t.Fatal("callbacks did not overlap")
		}
	}
	close(release)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if inputs[0].Budget == inputs[1].Budget || roots.Load() != 3 || r.budget.Usage().Bytes != 7 || r.budget.working != 0 {
		t.Fatal("shared root, lease or incorrect accounting")
	}
	for _, in := range inputs {
		if in.Budget.Active() {
			t.Fatal("lease escaped")
		}
		if a, ok := in.Files.(accountSource); ok {
			if _, err := a.ContainerPasswd(); !errors.Is(err, contract.ErrBudget) {
				t.Fatal("late account access")
			}
		}
	}
}

func TestAccessBoundsAndProcRelease(t *testing.T) {
	const dir = "/var/lib/inventory-collector-containers"
	r := fixture(t, config.Config{})
	const gone = 2147483647 // above Linux pid_max
	r.pids = func() ([]int, error) { return []int{1, gone}, nil }
	err := r.WithHost(t.Context(), func(in contract.Input) error {
		if in.Slot != identity.Host {
			return errors.New("wrong host")
		}
		for _, path := range []string{dir, dir + "/containers.v2.json", "/etc/os-release", "/usr/lib/os-release"} {
			if _, err := in.Files.Stat(path); err != nil {
				return err
			}
		}
		for _, path := range []string{"/etc/passwd", "/home/demo", dir + "/other", "/var/lib/dpkg/status"} {
			if _, err := in.Files.Stat(path); !errors.Is(err, contract.ErrDenied) {
				return errors.New("unexpected file permission")
			}
		}
		for _, name := range []string{"cmdline", "environ", "exe", "root", "fd", "net/tcp"} {
			if _, err := in.Files.ReadProc(1, name, 8192); !errors.Is(err, contract.ErrDenied) {
				return errors.New("unexpected proc permission")
			}
		}
		if _, err := in.Files.ReadProc(1, "status", 65537); !errors.Is(err, contract.ErrDenied) {
			return errors.New("status limit")
		}
		if _, err := in.Files.ReadProc(2, "stat", 8192); !errors.Is(err, contract.ErrNotExist) {
			return errors.New("departed before access")
		}
		for range 32 {
			if _, err := in.Files.ReadProc(gone, "mountinfo", 4<<20); !errors.Is(err, contract.ErrNotExist) {
				return errors.New("departed during access")
			}
			if r.budget.working != 0 || r.budget.Usage().Bytes != 0 {
				return errors.New("failed proc charge")
			}
		}
		data, err := in.Files.ReadProc(1, "stat", 8192)
		if err != nil || len(data) == 0 || r.budget.working != int64(len(data)) {
			return errors.New("proc reservation")
		}
		in.Budget.Release(int64(len(data)))
		if r.budget.working != 0 || r.budget.Usage().Bytes != int64(len(data)) {
			return errors.New("proc refund")
		}
		status, err := in.Files.ReadProc(1, "status", 65536)
		if err != nil || len(status) == 0 {
			return errors.New("status unavailable")
		}
		in.Budget.Release(int64(len(status)))
		root := in.Files.(interface{ ReadMountRoot(int) ([]byte, error) })
		if _, err := root.ReadMountRoot(2); !errors.Is(err, contract.ErrNotExist) {
			return errors.New("unlisted root")
		}
		if _, err := root.ReadMountRoot(0); !errors.Is(err, contract.ErrDenied) {
			return errors.New("invalid pid")
		}
		before := r.budget.Usage().Bytes
		line, err := root.ReadMountRoot(1)
		charged := r.budget.Usage().Bytes - before
		if err != nil || len(line) == 0 || charged < int64(len(line)) || charged > fsaccess.MountRootLimit || r.budget.working != int64(len(line)) {
			return errors.New("mount root accounting")
		}
		in.Budget.Release(int64(len(line)))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	off := fixture(t, config.Config{Collect: []string{"processes"}})
	if err := off.WithHost(t.Context(), func(in contract.Input) error {
		_, err := in.Files.Stat(dir + "/containers.v2.json")
		return err
	}); !errors.Is(err, contract.ErrDenied) {
		t.Fatal("list visible when disabled")
	}
}

func TestDepartedProcAndLargeTable(t *testing.T) {
	const departed = 2147483647
	for _, mode := range []string{"processes", "ports", "partial", "truncated"} {
		family, name := "ports", "net/tcp"
		if mode == "processes" {
			family, name = "processes", "stat"
		}
		r := fixture(t, config.Config{}, func(in contract.Input) contract.Result {
			data, err := in.Files.ReadProc(1, name, 1<<20)
			if err != nil || len(data) == 0 {
				panic("missing host evidence")
			}
			in.Budget.Release(int64(len(data)))
			result := contract.Result{Status: "read", Components: []contract.Component{candidate("host").Component}}
			if _, err := in.Files.ReadProc(departed, name, 4096); !errors.Is(err, contract.ErrNotExist) {
				panic("departed process")
			}
			if mode == "partial" || mode == "truncated" {
				if _, err := in.Files.ReadProc(1, name, 1); !errors.Is(err, contract.ErrTooLarge) {
					panic("large table")
				}
				result.Status, result.Skipped = mode, 1
			}
			return result
		})
		r.slots[0].Family, r.slots[0].Group = family, family
		p := host
		p.NetworkPIDs = []int{departed}
		got := r.Run(t.Context(), p)[0]
		want := "read"
		if mode == "partial" || mode == "truncated" {
			want = mode
		}
		if got.Status != want || len(got.Components) != 1 || got.Components[0].Name != "host" || (got.Skipped == 0) != (want == "read") {
			t.Fatal(mode, got.Status, got.Skipped)
		}
	}
}

func TestAccessFailureAndDeadline(t *testing.T) {
	r := fixture(t, config.Config{})
	stop := errors.New("close")
	for _, f := range []fakeRoot{{fileErr: stop}, {closeErr: stop}} {
		r.open = func(Place, *view) (root, error) { return f, nil }
		err := r.WithHost(t.Context(), func(in contract.Input) error {
			_ = in.Files.WithFile("/etc/os-release", contract.Limits{Read: 4}, func(contract.File) error { return nil })
			return nil
		})
		if !errors.Is(err, stop) {
			t.Fatal("close error lost", err)
		}
	}
	r.open = func(Place, *view) (root, error) { return accountRoot{err: stop}, nil }
	if err := r.WithPlace(t.Context(), Place{Slot: stringsSlot(), PID: 9}, func(in contract.Input) error {
		data, err := in.Files.(accountSource).ContainerPasswd()
		if data != nil {
			panic("unverified account data")
		}
		return err
	}); !errors.Is(err, stop) {
		t.Fatal("account error lost", err)
	}
	if err := r.WithHost(t.Context(), func(contract.Input) error { panic("qzmark") }); !errors.Is(err, contract.ErrUnreadable) {
		t.Fatal("panic leaked")
	}
	r.timeout = 50 * time.Millisecond
	release := make(chan struct{})
	defer close(release)
	if err := r.WithHost(t.Context(), func(in contract.Input) error {
		<-release
		return nil
	}); !errors.Is(err, contract.ErrBudget) || !r.Hung() {
		t.Fatal("deadline lost")
	}
}

func TestDiscoveryAndRegistryShareClaims(t *testing.T) {
	r := fixture(t, config.Config{}, consume(false))
	b := r.budget
	b.usage.Bytes = MaxBytes - 4096
	if !b.DiscoveryOpen() || b.DiscoveryClaim(8) != 8 {
		t.Fatal("initial discovery claim")
	}
	b.DiscoveryRefund(9)
	b.DiscoveryRefund(-1)
	if b.Usage().Bytes != MaxBytes-4088 {
		t.Fatal("invalid refund")
	}
	b.DiscoveryRefund(8)
	var wg sync.WaitGroup
	var claimed atomic.Int64
	start := make(chan struct{})
	for range 32 {
		wg.Go(func() {
			<-start
			if b.DiscoveryOpen() {
				claimed.Add(int64(b.DiscoveryClaim(256)))
			}
		})
	}
	wg.Go(func() {
		<-start
		r.Run(t.Context(), host)
	})
	close(start)
	wg.Wait()
	used := b.Usage()
	if used.Bytes != MaxBytes || claimed.Load() < 4092 || claimed.Load() > 4096 || b.DiscoveryOpen() || b.DiscoveryClaim(1) != 0 {
		t.Fatal(used, claimed.Load())
	}
	if err := r.WithHost(t.Context(), func(contract.Input) error { panic("exhausted") }); !errors.Is(err, contract.ErrBudget) {
		t.Fatal("exhausted access")
	}
	expired, err := Resume(Usage{Started: time.Now().Add(-MaxDuration)})
	if err != nil || expired.DiscoveryOpen() || expired.DiscoveryClaim(1) != 0 {
		t.Fatal("expired budget")
	}
}

func TestFreshAdmissionPerScan(t *testing.T) {
	r := fixture(t, config.Config{})
	calls := 0
	r.pids = func() ([]int, error) {
		calls++
		if calls == 1 {
			return []int{1}, nil
		}
		return []int{1, 123}, nil
	}
	for i := range 3 {
		err := r.WithHost(t.Context(), func(in contract.Input) error {
			h := in.Files.(hostView)
			if i < 2 {
				ids, err := h.ScanPIDs()
				if err != nil {
					return err
				}
				ids[0] = 123 // no write through the returned list
			}
			if err := h.checkPID(1); err != nil {
				return err
			}
			if err := h.checkPID(123); (i == 0 && err != contract.ErrNotExist) || (i != 0 && err != nil) {
				return errors.New("wrong PID admission")
			}
			return nil
		})
		if err != nil || calls != min(i+1, 2) {
			t.Fatal("admission across scans", err, calls)
		}
	}
}
