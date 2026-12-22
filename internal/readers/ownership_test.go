package readers

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type installedRoot struct {
	fakeRoot
	rpm, merged bool
}

func (f installedRoot) Stat(p string) (fsaccess.Info, error) {
	switch {
	case p == "/bin", p == "/usr/bin" && f.merged:
		return fsaccess.Info{Dev: 1, Ino: 2, IsDir: true}, nil
	case p == "/usr/bin":
		return fsaccess.Info{Dev: 1, Ino: 3, IsDir: true}, nil
	case f.rpm && p == "/var/lib/rpm/rpmdb.sqlite":
		return fsaccess.Info{Dev: 1, Ino: 4}, nil
	}
	return fsaccess.Info{}, contract.ErrNotExist
}

func candidate(name string, paths ...string) contract.UnprovenComponent {
	return contract.UnprovenComponent{
		Component: contract.Component{Type: "library", BOMRef: name, Name: name, Version: "1"},
		Paths:     paths, Device: 1, Inode: 9,
	}
}

func TestOwnershipPerFileAndComponent(t *testing.T) {
	for _, mode := range []string{"owned", "free", "two paths", "rpm", "local", "failed", "close", "separate", "missing", "stat only"} {
		calls := 0
		var query []string
		const location = "/usr/bin/qzmark"
		apt := contract.Spec{Family: "apt", Group: "packages", Kind: "package_database", Files: []string{"/file"}, Read: success}
		apt.Owned = func(in contract.Input, paths []string) ([]string, error) {
			calls++
			query = paths
			deadline, _ := in.Budget.(*lease).ctx.Deadline()
			if left := time.Until(deadline); left > 120*time.Second || left < 110*time.Second {
				panic("missing ownership deadline")
			}
			if mode == "stat only" {
				_, _ = in.Files.Stat("/file")
				return nil, nil
			}
			success(in)
			switch mode {
			case "owned":
				return []string{"/bin/qzmark"}, nil
			case "failed":
				return nil, errors.New("/home/qzmark")
			}
			return nil, nil
		}
		if mode == "missing" {
			apt.Read = func(contract.Input) contract.Result { return contract.Result{Status: "absent"} }
		}
		goReader := contract.Spec{Family: "gobin", Group: "runtimes", Kind: "go_binaries", Files: []string{"/file"}}
		goReader.Read = func(in contract.Input) contract.Result {
			res := success(in)
			for _, name := range []string{"stdlib", "mod-a", "mod-b"} {
				c := candidate(name, "/usr/local/bin/qzmark", location)
				if mode == "local" {
					c.Paths = []string{location, "/usr/local/bin/qzmark"}
				}
				res.Unproven = append(res.Unproven, c)
				if mode == "two paths" {
					res.Unproven = append(res.Unproven, candidate(name, "/bin/qzmark", location))
				}
			}
			return res
		}
		r := fixture(t, config.Config{})
		rpm := r.slots[3]
		rpm.Read = nil
		r.slots = []contract.Spec{apt, rpm, goReader}
		r.open = func(p Place, v *view) (root, error) {
			root := installedRoot{rpm: mode == "rpm", merged: mode != "separate"}
			return root, nil
		}
		if mode == "close" {
			open := r.open
			aptRoots := 0
			r.open = func(p Place, v *view) (root, error) {
				if v.spec.Family == "apt" {
					aptRoots++
					if aptRoots > 1 {
						return installedRoot{fakeRoot: fakeRoot{closeErr: fsaccess.ErrMountChanged}, merged: true}, nil
					}
				}
				return open(p, v)
			}
		}
		got := r.Run(t.Context(), host)
		last := got[len(got)-1]
		want, skipped, status := 3, 0, "read"
		switch mode {
		case "owned":
			want = 0
		case "failed", "close", "rpm", "stat only":
			want, skipped, status = 0, 3, "partial"
		}
		if len(last.Components) != want || last.Status != status || last.Skipped != skipped ||
			mode == "close" && last.AccessReason != "mount_changed" {
			t.Fatalf("%s: %+v", mode, got)
		}
		if mode == "missing" || mode == "local" {
			if calls != 0 {
				t.Fatal("unnecessary query")
			}
		} else if calls != 1 || !slices.Contains(query, location) || slices.Contains(query, "/usr/local/bin/qzmark") ||
			slices.Contains(query, "/bin/qzmark") != (mode != "separate") {
			t.Fatal(mode, calls, query)
		}
		b, err := json.Marshal(got)
		if err != nil || strings.Contains(string(b), "qzmark") || strings.Contains(string(b), "Unproven") || strings.Contains(string(b), "Paths") {
			t.Fatal("local evidence escaped")
		}
	}
}

func TestToolOwnershipGap(t *testing.T) {
	c := candidate("go/program", "/home/sample/go/bin/probe")
	c.Component.Components = []contract.Component{candidate("module").Component}
	r := fixture(t, config.Config{}, success, success)
	tools := Target{Family: "tools", Status: "partial", Skipped: 1, ToolResults: map[string]contract.ToolResult{
		"npm": {Status: "partial", Skipped: 1},
		"go":  {Status: "read"},
	}}
	rows := []collected{{Target: Target{Family: "apt", Status: "partial"}}, {Target: tools, pending: []contract.UnprovenComponent{c, c}}}
	r.resolveOwnership(t.Context(), host, rows)
	got := rows[1].Target
	if got.Skipped != 3 || len(got.Components) != 0 ||
		got.ToolResults["go"] != (contract.ToolResult{Status: "partial", Skipped: 2}) ||
		got.ToolResults["npm"] != (contract.ToolResult{Status: "partial", Skipped: 1}) {
		t.Fatal(got)
	}
}

func TestNestedOwnershipAndSize(t *testing.T) {
	for _, state := range []string{"read", "partial", "owned"} {
		c := candidate("program", "/opt/probe")
		child := candidate("module").Component
		child.Components = []contract.Component{candidate("dependency").Component}
		c.Component.Components = []contract.Component{child}
		r := fixture(t, config.Config{}, success, success)
		r.slots[1].Owned = func(in contract.Input, paths []string) ([]string, error) {
			success(in)
			if state == "owned" {
				return paths, nil
			}
			return nil, nil
		}
		rows := []collected{{Target: Target{Family: "apt", Status: "read"}}, {Target: Target{Status: "read"}, pending: []contract.UnprovenComponent{c, c}}}
		if state == "partial" {
			rows[0].Status = "partial"
		}
		r.resolveOwnership(t.Context(), host, rows)
		got := rows[1].Target
		switch state {
		case "partial":
			if got.Status != "partial" || got.Skipped != 3 || len(got.Components) != 0 {
				t.Fatal(got)
			}
		case "owned":
			if got.Status != "read" || got.Skipped != 0 || len(got.Components) != 0 {
				t.Fatal(got)
			}
		case "read":
			if len(got.Components) != 1 || ComponentCount(got.Components[0]) != 3 {
				t.Fatal(got)
			}
			buf, _ := json.Marshal(got.Components[0])
			targets := []Target{got}
			keep, err := Fit(MaxInventory-len(buf)+1, targets, []Part{{0, len(buf), ComponentCount(got.Components[0]), ArchiveOrProgram}})
			if err != nil || keep[0] || targets[0].Skipped != 3 {
				t.Fatal("nested inventory truncation")
			}
		}
	}
}
