package detect

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/apt"

func compareDebVersions(a, b string) int {
	return apt.CompareDebVersions(a, b)
}
