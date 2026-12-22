package pypi

import (
	_ "embed"
	"slices"
	"strings"
	"testing"
)

//go:embed testdata/summary.golden
var summary string

func TestGoldenAndBudget(t *testing.T) {
	v := &view{dirs: map[string][]string{"/app": {"requirements.txt"}}, files: map[string]string{"/app/poetry.lock": poetry, "/app/requirements.txt": pin + "\n-r BAIT", "/app/uv.lock": uv, "/app/Pipfile.lock": pipfile}}
	in := input(t, v, false)
	r := read(in)
	clean(t, r)
	var rows []string
	for _, c := range r.Components {
		eco, _, _ := strings.Cut(c.BOMRef, "/")
		coordinate := c.Purl
		if coordinate == "" {
			coordinate = "private"
		}
		rows = append(rows, eco+" "+c.Type+" "+coordinate)
	}
	slices.Sort(rows)
	if r.Status+"\n"+strings.Join(rows, "\n")+"\n" != summary {
		t.Error("summary changed")
	}
	in.Budget = meter{blocked: true}
	r = read(in)
	if r.Status != "truncated" || r.Skipped == 0 || len(r.Components) != 0 {
		t.Error("exhausted budget")
	}
}
