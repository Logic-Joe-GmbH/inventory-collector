package jslock

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

func Slot() contract.Spec {
	return contract.ApplicationSlot(contract.Spec{
		Read:   read,
		Family: "jslock", Group: "applications", Kind: "lockfile", Target: "lockfile:jslock",
		Lockfiles: []contract.LockfilePattern{
			{Kind: "composer", Pattern: "composer.lock"},
			{Kind: "npm", Pattern: "package-lock.json"},
			{Kind: "pnpm", Pattern: "pnpm-lock.yaml"},
			{Kind: "yarn", Pattern: "yarn.lock"},
			{Kind: "bun", Pattern: "bun.lock"},
			{Kind: "bun", Pattern: "bun.lockb"},
			{Kind: "npm", Pattern: "node_modules/.package-lock.json"},
			{Kind: "composer", Pattern: "vendor/composer/installed.json"},
		},
	})
}
