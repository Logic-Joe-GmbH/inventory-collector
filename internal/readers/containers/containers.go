package containers

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

const Directory = "/var/lib/inventory-collector-containers"
const List = Directory + "/containers.v2.json"

// Discovery binds containers.Search.Read for each search.
func Slot() contract.Spec {
	return contract.Spec{
		Family: "containers", Group: "containers", Kind: "container_list", Target: "containers",
		Files: []string{Directory, List},
	}
}
