package processes

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

// Discovery binds Read to the process measurements for each host search.
func Slot() contract.Spec {
	return contract.Spec{
		Family: "processes", Group: "processes", Kind: "processes", Target: "processes",
	}
}
