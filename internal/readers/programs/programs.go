// Package programs inventories executables explicitly named by systemd services.
package programs

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

func Slot() contract.Spec {
	s := contract.Spec{
		Family: "programs", Group: "programs", Kind: "programs", Target: "programs",
		Find: Find, Read: read, Finalize: finalize,
		Files: []string{
			"/etc/systemd/system/*.service",
			"/usr/local/lib/systemd/system/*.service",
			"/lib/systemd/system/*.service",
			"/usr/lib/systemd/system/*.service",
			"@program",
		},
		Dirs: []string{
			"/etc/systemd/system",
			"/usr/local/lib/systemd/system",
			"/usr/lib/systemd/system",
			"/lib/systemd/system",
		},
	}
	// Stat only. A unit link must not gain access to a drop-in through
	// the primary file patterns, and no drop-in directory is listed.
	for _, dir := range s.Dirs {
		s.SideFiles = append(s.SideFiles, dir+"/*.service.d", dir+"/service.d")
	}
	return s
}
