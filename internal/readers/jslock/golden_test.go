package jslock

import (
	_ "embed"
	"slices"
	"strings"
	"testing"
)

//go:embed testdata/summary.golden
var summary string

func TestGoldenAndBudget(t *testing.T) {
	v := &view{files: map[string]string{"/app/node_modules/.package-lock.json": npm, "/app/bun.lock": bun, "/app/yarn.lock": berry, "/app/vendor/composer/installed.json": composer}}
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
