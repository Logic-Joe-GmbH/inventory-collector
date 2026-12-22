package java_test

import (
	"bytes"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cargo"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/gobin"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/java"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/runtimes"
)

type masked struct {
	contract.View
}

func (masked) ReadDir(string) ([]string, error) {
	return []string{"test.jar"}, nil
}

func (masked) WithFile(string, contract.Limits, func(contract.File) error) error {
	return contract.ErrMasked
}

func (masked) Active() bool       { return true }
func (masked) Reserve(int64) bool { return true }
func (masked) Release(int64)      {}

func TestMaskedFiles(t *testing.T) {
	names, _ := identity.New(bytes.Repeat([]byte{7}, 32), identity.Options{})
	in := contract.Input{Files: masked{}, Budget: masked{}, Slot: identity.Host, Names: names,
		Application: "/srv/synthetic", Homes: []string{"/home/qzmark"}}
	for _, spec := range []contract.Spec{runtimes.Slot(), java.Slot(), gobin.Slot(), cargo.Slot()} {
		got := spec.Read(in)
		if got.Status != "read" || got.Skipped != 0 || len(got.Components)+len(got.Unproven)+len(got.Owners) != 0 {
			t.Error(spec.Family, got.Status, got.Skipped)
		}
	}
}
