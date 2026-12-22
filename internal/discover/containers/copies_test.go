package containers

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func TestCopyEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, status, reason string
		err                  error
	}{
		{"permission", "unreadable", "", fsaccess.ErrDenied},
		{"io", "unreadable", "", fsaccess.ErrUnreadable},
		{"descriptor", "unreadable", "", fsaccess.ErrDescriptors},
		{"unknown", "unreadable", "", errors.New("/BAIT/secret")},
		{"projection", "unreadable", "", nil},
		{"budget", "truncated", "budget_exhausted", contract.ErrBudget},
		{"wrong", "unreadable", "wrong_root", fsaccess.ErrWrongRoot},
		{"empty", "unreadable", "empty_root", fsaccess.ErrEmptyRoot},
		{"mount", "not_collected", "mount_skipped", fsaccess.ErrMountSkipped},
		{"changed", "stale", "list_changed", fsaccess.ErrMountChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, _ := distinct(2)
			opts := v.options()
			var bad identity.SlotKey
			opts.Passwd = func(p readers.Place) ([]byte, error) {
				if p.PID != 2 {
					return []byte("user:x:1000:1000::/home/user:/bin/sh\n"), nil
				}
				bad = p.Slot
				if tc.err == nil {
					return []byte("BAIT:broken\n"), nil
				}
				return nil, fmt.Errorf("/BAIT: %w", tc.err)
			}
			s := New(opts)
			r := s.Collect(v.confirm(s), func(p readers.Place) []readers.Target {
				if p.PID != 3 {
					t.Fatal("read after failed projection")
				}
				return okCopy(p)
			})
			if r.Retry != (tc.status == "stale") {
				t.Fatal("unexpected retry decision", r.Retry)
			}
			if r.List.Status != "read" || len(r.Slots) != 2 || bad == "" {
				t.Fatal("lost enumeration")
			}
			for i, slot := range *r.List.Slots {
				got := r.Slots[i]
				data, ok := r.Contents[slot.Key]
				if slot.Key != bad {
					if !ok || got.Status != "read" || len(data.Variants) != 1 {
						t.Fatal("lost readable neighbour")
					}
					continue
				}
				var want []string
				if tc.reason != "" {
					want = []string{tc.reason}
				}
				if got.Status != tc.status || got.Skipped != 1 || !slices.Equal(got.Reasons, want) || len(data.Variants) != 0 {
					t.Fatal("wrong gap", got.Status, got.Skipped, got.Reasons)
				}
			}
			b, err := json.Marshal(r)
			if err != nil || strings.Contains(string(b), "BAIT") {
				t.Fatal("private text escaped")
			}
		})
	}
}

func TestCopyReaderFailure(t *testing.T) {
	for _, reason := range []string{"descriptor_limit", "close_failed", ""} {
		v, _ := setup(1)
		s := New(v.options())
		r := s.Collect(v.confirm(s), func(p readers.Place) []readers.Target {
			rows := okCopy(p)
			rows[0].AccessReason, rows[0].Status = reason, "unreadable"
			return rows
		})
		if r.Retry || r.Slots[0].Status != "unreadable" || len(r.Slots[0].Reasons) != 0 || len(r.Contents) != 0 {
			t.Fatal("reader failure was not isolated", reason)
		}
	}
}

func TestCopyGap(t *testing.T) {
	v, _ := setup(2)
	s := New(v.options())
	r := s.Collect(v.confirm(s), nil)
	if r.Retry || r.Slots[0].Status != "not_collected" || r.Slots[0].Skipped != 2 || len(r.Slots[0].Reasons) != 0 {
		t.Fatal("nil reader invented a mount")
	}
	v.pids = v.pids[:2]
	r = v.collect()
	if !r.Retry || r.List.Status != "partial" || r.Slots[0].Status != "partial" ||
		r.Slots[0].Skipped != 1 || !slices.Equal(r.Slots[0].Reasons, []string{"list_changed"}) {
		t.Fatal("missing group not counted")
	}
	for _, data := range r.Contents {
		if len(data.Targets) != 1 || data.Targets[0].Status != "partial" || len(data.Variants) != 1 || data.Variants[0].Count != 1 {
			t.Fatal("incomplete coverage")
		}
	}
	if len(r.Contents) != 1 {
		t.Fatal("lost surviving copy")
	}
}

type failedProcessRead struct {
	*fixture
}

func (v failedProcessRead) ReadProc(pid int, name string, limit int64) ([]byte, error) {
	if pid == 2 && name == "stat" {
		return nil, contract.ErrDenied
	}
	return v.fixture.ReadProc(pid, name, limit)
}

func TestCopyVerificationFailure(t *testing.T) {
	v, _ := distinct(2)
	s := New(v.options())
	v.in.Files = failedProcessRead{v}
	r := s.Collect(v.confirm(s), okCopy)
	if r.Retry || r.List.Status != "partial" || len(r.Contents) != 1 {
		t.Fatal("unreadable process is not proof of departure")
	}
	key := s.keys[s.snapshot.Groups[0]]
	for i, slot := range *r.List.Slots {
		if slot.Key == key && (r.Slots[i].Status != "unreadable" || len(r.Slots[i].Reasons) != 0) {
			t.Fatal("lost process read failure")
		}
	}
}

func TestFinalListFailure(t *testing.T) {
	for _, problem := range []error{contract.ErrDenied, contract.ErrBudget} {
		v, _ := setup(1)
		s := New(v.options())
		r := s.Collect(v.confirm(s), func(p readers.Place) []readers.Target {
			v.errorOpen = problem
			return okCopy(p)
		})
		if r.Retry || problem == contract.ErrDenied && r.List.Status != "partial" ||
			problem == contract.ErrBudget && (r.List.Status != "truncated" || !slices.Equal(r.List.Reasons, []string{"budget_exhausted"})) {
			t.Fatal("final read treated as list turnover")
		}
	}
}
