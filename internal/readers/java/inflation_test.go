package java

import (
	"bytes"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func TestInflationAcrossArchives(t *testing.T) {
	inner := pack(t, pomName, pomData)
	lib := pack(t, "lib/app.jar", inner)
	s := scan{in: input(nil, false), refs: map[string]bool{}, result: contract.Result{Status: "read"}, left: maxRead}
	s.inflated = maxRead - uint64(len(inner)+len(pomData))
	for i := range 2 {
		file := fixtureFile{Reader: bytes.NewReader([]byte(lib))}
		a, err := Open(file, s.in.Budget, &s.left)
		if err != nil {
			t.Fatal(err)
		}
		s.inspect(a, []string{"/app/a.jar", "/app/b.jar"}[i], nil, ordinary)
		a.Close()
		if len(s.result.Components) != 1 || s.result.Skipped != i || s.inflated != maxRead {
			t.Fatal("cumulative inflation", i)
		}
	}
	if s.result.Status != "truncated" {
		t.Fatal("invisible limit")
	}
}
