package resources

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

// Discovery binds Read to the resource measurements for each host search.
func Slot() contract.Spec {
	return contract.Spec{
		Family: "resources", Group: "resources", Kind: "resources", Target: "resources",
	}
}
