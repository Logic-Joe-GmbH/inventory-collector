package readers

import (
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/apk"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/apt"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cargo"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/drupal"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/firstspirit"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/gobin"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/java"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/joomla"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/jslock"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/magento"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/ports"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/processes"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/programs"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/pypi"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/resources"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/reader"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/runtimes"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/shopware"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/shopware5"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/tools"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/typo3"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/wordpress"
)

// LockfilePatterns is the discovery vocabulary including installed manifests.
func LockfilePatterns() []contract.LockfilePattern {
	var patterns []contract.LockfilePattern
	for _, spec := range Slots() {
		patterns = append(patterns, spec.Lockfiles...)
	}
	return patterns
}

// Slots returns a fresh table. Families own only their own package.
// The database helpers (SQLite, BDB and header) are not separate targets.
func Slots() []contract.Spec {
	return []contract.Spec{
		apt.OSRelease(),
		apt.Slot(),
		apk.Slot(),
		reader.Slot(),
		runtimes.Slot(),
		java.Slot(),
		gobin.Slot(),
		cargo.Slot(),
		jslock.Slot(),
		pypi.Slot(),
		tools.Slot(),
		wordpress.Slot(),
		shopware.Slot(),
		typo3.Slot(),
		drupal.Slot(),
		magento.Slot(),
		joomla.Slot(),
		shopware5.Slot(),
		firstspirit.Slot(),
		containers.Slot(),
		processes.Slot(),
		resources.Slot(),
		ports.Slot(),
		programs.Slot(),
	}
}
