package readers

import (
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func TestMaskedDoesNotCountAsGap(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/dev/null", dir+"/masked"); err != nil {
		t.Fatal(err)
	}
	p := host
	p.LocalOverlay = func(m fsaccess.Mount) bool { return m.Point == "/" }
	p.Homes = []string{"/home/qzmark"}
	r := fixture(t, config.Config{})
	r.open = openRoot
	r.slots = nil
	for _, family := range []string{"programs", "runtimes"} {
		spec := contract.Spec{Family: family, Group: family, Dirs: []string{dir}, Files: []string{dir + "/*"}}
		spec.Read = func(in contract.Input) contract.Result {
			if !slices.Equal(in.Homes, p.Homes) {
				panic("missing home evidence")
			}
			if family == "programs" && contract.ChecksumRemaining(in.Budget) != MaxChecksums {
				panic("lease lost checksum capability")
			}
			_, _ = in.Files.ReadDir(dir)
			err := in.Files.WithFile(dir+"/masked", contract.Limits{Read: 1}, func(contract.File) error {
				panic("mask opened")
			})
			if !errors.Is(err, contract.ErrMasked) {
				panic("wrong mask result")
			}
			return contract.Result{Status: "read"}
		}
		r.slots = append(r.slots, spec)
	}
	for _, got := range r.Run(t.Context(), p) {
		if got.Status != "read" || got.Skipped != 0 || got.SideFailures != 0 || got.Reason != "" || got.AccessReason != "" {
			t.Fatal(got)
		}
	}
	if r.budget.Usage().Bytes != 0 {
		t.Fatal("mask consumed data")
	}
}
