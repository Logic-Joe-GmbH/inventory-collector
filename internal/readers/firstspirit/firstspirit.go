// Package firstspirit reads only the server archive index and FSM descriptors.
package firstspirit

import (
	"errors"
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cmscommon"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/java"
)

const (
	server  = "server/lib-isolated"
	modules = "data/modules"
	maxRead = 512 << 20
)

func Slot() contract.Spec {
	return contract.Spec{
		Family: "firstspirit", Group: "cms", Kind: "cms_extensions", Target: "cms:firstspirit",
		Read: read,
		Dirs: []string{"@app/" + server, "@app/" + modules},
		Files: []string{
			"@app/" + server + "/fs-isolated-server.jar",
			"@app/" + server + "/fs-isolated-server-*.jar",
			"@app/" + modules + "/*.fsm",
		},
	}
}

var release = regexp.MustCompile(`^fs-isolated-server-(5\.2\.[0-9]{6}|20[0-9]{2}\.[1-9][0-9]?)\.jar$`)

func Marker(name string) bool {
	return name == "fs-isolated-server.jar" ||
		(strings.HasPrefix(name, "fs-isolated-server-") && strings.HasSuffix(name, ".jar"))
}

// Do not substitute installation or wrapper metadata for a server version.
func serverVersion(name string) string {
	if match := release.FindStringSubmatch(name); match != nil {
		return match[1]
	}
	return ""
}

func moduleKey(in contract.Input, name string) string {
	switch name {
	case "":
		return ""
	case "Formcentric", "BasicWorkflows":
		return name
	}
	local, err := in.Names.Local(identity.Service, in.Slot, "firstspirit:"+name, identity.Sensitive)
	if err != nil {
		return ""
	}
	return string(local.Key)
}

func read(in contract.Input) contract.Result {
	left := int64(maxRead)
	ambiguous := false
	result := cmscommon.Run(in, "firstspirit", func(s *cmscommon.Scan) {
		names, err := in.Files.ReadDir(in.Application + "/" + server)
		switch {
		case errors.Is(err, contract.ErrNotExist), errors.Is(err, contract.ErrMasked):
			return
		case errors.Is(err, contract.ErrBudget), errors.Is(err, contract.ErrTooLarge), len(names) > 4096:
			s.Skip(1)
			return
		case err != nil:
			s.Gap()
			return
		}
		var jar string
		for _, name := range names {
			if !in.Budget.Active() {
				s.Skip(1)
				return
			}
			if !Marker(name) {
				continue
			}
			if jar != "" || len(name) > 255 || strings.ContainsAny(name, "/\\") {
				ambiguous = jar != ""
				s.Gap()
				return
			}
			jar = name
		}
		if jar == "" {
			return
		}
		if !inspect(in, s, &left, server+"/"+jar, nil) {
			return
		}
		s.Core(serverVersion(jar))
		if !s.Each(modules, false, 1300, func(name string) {
			if !strings.HasSuffix(name, ".fsm") {
				return
			}
			var key, version string
			if inspect(in, s, &left, modules+"/"+name, func(data []byte) {
				key = moduleKey(in, s.ModuleName(data))
				version = s.XMLVersion(data, "module", "version", "")
			}) {
				if key == "" {
					s.Gap()
					return
				}
				s.Extension("plugins", key, version)
			}
		}) {
			s.Gap()
		}
	})
	if ambiguous && result.Status == "partial" {
		result.Reason = "identity_unknown"
	}
	return result
}

// Commit parsed values only after the guarded file has closed successfully.
func inspect(in contract.Input, s *cmscommon.Scan, left *int64, file string, module func([]byte)) bool {
	full := in.Application + "/" + file
	ok := false
	limits := contract.Limits{Read: maxRead, Memory: 17 << 20}
	err := in.Files.WithFile(full, limits, func(f contract.File) error {
		if f.Resolved() != full {
			return contract.ErrDenied
		}
		var err error
		if module == nil {
			err = java.CheckIndex(f, in.Budget, left)
		} else {
			err = descriptor(f, in.Budget, left, module)
		}
		switch {
		case err == nil:
			ok = true
		case java.Limited(err):
			s.Skip(1)
		default:
			s.Gap()
		}
		return nil
	})
	switch {
	case err == nil:
		return ok
	case errors.Is(err, contract.ErrBudget), errors.Is(err, contract.ErrTooLarge):
		s.Skip(1)
	case !errors.Is(err, contract.ErrMasked):
		s.Gap()
	}
	return false
}

// An isolated server prefers its own descriptor. Fall back only if the
// entry is absent, never when a present entry is corrupt or over budget.
func descriptor(f contract.File, meter contract.Meter, left *int64, use func([]byte)) error {
	a, err := java.Open(f, meter, left)
	if err != nil {
		return err
	}
	defer a.Close()
	const isolated = "META-INF/module-isolated.xml"
	if a.Has(isolated) {
		return a.Read(isolated, 64<<10, use)
	}
	return a.Read("META-INF/module.xml", 64<<10, use)
}
