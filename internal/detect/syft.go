package detect

import (
	"strconv"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
)

// syftTargets: the entry syft of the configuration is read, but the program is no longer
// run; the collector starts no other program at all. Every configured directory stays a
// target of its own, with the identifier and the prefix it had, and reports that it is not
// supported: the platform keeps what it knew of it and shows that it was not read. Nothing
// of the directories or of the program is opened.
func syftTargets(syft *config.Syft) []Target {
	targets := make([]Target, 0, len(syft.Targets))
	for index, scan := range syft.Targets {
		parentRef := ""
		if scan.Service != "" {
			parentRef = appRef(scan.Service)
		}
		targets = append(targets, Target{
			ID: "syft:" + strconv.Itoa(index), Kind: KindSyft, Status: StatusUnsupported,
			RefPrefix: syftRefPrefix(parentRef, index),
		})
	}
	return targets
}

func syftRefPrefix(parentRef string, index int) string {
	prefix := "syft/" + strconv.Itoa(index) + "/"
	if parentRef != "" {
		prefix = parentRef + "/" + prefix
	}
	return prefix
}
