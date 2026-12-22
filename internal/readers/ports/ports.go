package ports

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

// Discovery binds Read to the port measurements for each host search.
func Slot() contract.Spec {
	return contract.Spec{
		Family: "ports", Group: "ports", Kind: "ports", Target: "ports",
	}
}
