package cargo

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

func Slot() contract.Spec {
	return contract.Spec{
		Read:   read,
		Family: "cargo", Group: "tools", Kind: "tools", Target: "tools:cargo",
		Files: []string{
			"@home/.cargo/.crates2.json",
		},
	}
}
