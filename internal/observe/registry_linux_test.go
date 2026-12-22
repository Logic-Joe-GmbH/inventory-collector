package observe

import (
	"errors"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func runRegistry(t *testing.T, budget *readers.Budget, processes, resources, ports contract.Reader) []readers.Target {
	t.Helper()
	_, in, _ := setup(t, false)
	cfg := config.Config{Collect: []string{"processes", "resources", "ports"}}
	reg, err := readers.New(&cfg, in.Names, budget)
	if err != nil {
		t.Fatal(err)
	}
	err = reg.Bind(readers.Adapters{
		Processes: processes, Resources: resources, Ports: ports,
		Containers: disabled, WordPress: disabled, Shopware: disabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	return reg.Run(t.Context(), readers.Place{
		Slot:         identity.Host,
		LocalOverlay: func(m fsaccess.Mount) bool { return m.Point == "/" },
	})
}

func disabled(contract.Input) contract.Result { return contract.Result{Status: "not_collected"} }

func TestDiskAccessGuardAndBudget(t *testing.T) {
	budget := readers.NewBudget()
	type projection interface {
		ObserveDisks() (fsaccess.Disks, error)
	}
	calls := 0
	deny := func(in contract.Input) contract.Result {
		before := budget.Usage()
		got, err := in.Files.(projection).ObserveDisks()
		if !errors.Is(err, contract.ErrDenied) || len(got.Local) != 0 || budget.Usage() != before {
			t.Error("disk access outside resources")
		}
		calls++
		return disabled(in)
	}
	measure := func(in contract.Input) contract.Result {
		before := budget.Usage()
		r := new(Search).Resources(in)
		after := budget.Usage()
		if after.Opens-before.Opens != 4 || after.Bytes <= before.Bytes || after.Bytes-before.Bytes >= 4*(4<<20) {
			t.Error("mount snapshots not metered", before, after)
		}
		calls++
		return r
	}
	runRegistry(t, budget, deny, measure, deny)
	if calls != 3 {
		t.Fatal("missing registry adapter", calls)
	}
}

// Four independent starters race enumeration, lookup and the three reads.
// The test namespace is the host. Like the separate scale probe, use a
// live stat proof for this namespace and exercise the real registry lease.
func TestRegistryProcessChurn(t *testing.T) {
	var workers sync.WaitGroup
	var starts atomic.Int64
	stop := make(chan struct{})
	for range 4 {
		workers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					if exec.Command("sh", "-c", ":").Run() != nil {
						t.Error("could not start short process")
						return
					}
					starts.Add(1)
				}
			}
		})
	}
	defer func() {
		close(stop)
		workers.Wait()
	}()
	var policy fsaccess.Policy
	lookup := func(pid int) Location {
		raw, err := policy.ReadProc(pid, "stat", 8192)
		if errors.Is(err, contract.ErrNotExist) {
			return Location{Departed: true}
		}
		p, ok := parseStat(raw, pid)
		if err != nil || !ok {
			return Location{}
		}
		return Location{Slot: identity.Host, Start: p.start, Departed: p.dead}
	}
	read := 0
	for range 20 {
		s := &Search{Lookup: lookup}
		targets := runRegistry(t, readers.NewBudget(), s.Processes, disabled, disabled)
		for _, target := range targets {
			if target.Family == "processes" {
				got := s.Confirm(targets).Processes
				if target.Status != "read" || target.Skipped != 0 || got == nil || len(got.Groups) == 0 {
					t.Errorf("process observation %s/%s/%d", target.Status, target.Reason, target.Skipped)
					continue
				}
				read++
			}
		}
	}
	t.Logf("%d/20 read with four starters, %d short processes", read, starts.Load())
	if read != 20 || starts.Load() < 4 {
		t.Fatal("incomplete churn coverage")
	}
}
