package gobin

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

func Slot() contract.Spec {
	return contract.Spec{
		Read:   read,
		Family: "gobin", Group: "runtimes", Kind: "go_binaries", Target: "go_binaries",
		Files: []string{
			"/usr/local/bin/*",
			"/opt/*/bin/*",
			"@program",
		},
		Dirs: []string{
			"/usr/local/bin",
			"/opt",
			"/opt/*/bin",
		},
	}
}
