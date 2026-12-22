package tools

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

func Slot() contract.Spec {
	return contract.Spec{
		Read:   read,
		Family: "tools", Group: "tools", Kind: "tools", Target: "tools",
		Files: []string{
			"/usr/lib/node_modules/*/package.json",
			"/usr/lib/node_modules/@*/*/package.json",
			"/usr/lib/node_modules/.package-lock.json",
			"/usr/local/lib/node_modules/*/package.json",
			"/usr/local/lib/node_modules/@*/*/package.json",
			"/usr/local/lib/node_modules/.package-lock.json",
			"@home/.nvm/versions/node/*/lib/node_modules/*/package.json",
			"@home/.nvm/versions/node/*/lib/node_modules/@*/*/package.json",
			"@home/.nvm/versions/node/*/lib/node_modules/.package-lock.json",
			"@home/.npm-global/lib/node_modules/*/package.json",
			"@home/.npm-global/lib/node_modules/@*/*/package.json",
			"@home/.npm-global/lib/node_modules/.package-lock.json",
			"@home/.local/share/pnpm/global/*/pnpm-lock.yaml",
			"@home/.local/share/pnpm/global/v11/??-????????????????-*/pnpm-lock.yaml",
			"@home/.config/yarn/global/yarn.lock",
			"@home/.bun/install/global/bun.lock",
			"@home/.bun/install/global/bun.lockb",
			"@home/.local/share/pipx/venvs/*/lib/python3.*/site-packages/*.dist-info/METADATA",
			"/opt/pipx/venvs/*/lib/python3.*/site-packages/*.dist-info/METADATA",
			"@home/.config/composer/vendor/composer/installed.json",
			"@home/go/bin/*",
		},
		Dirs: []string{
			"/usr/lib/node_modules",
			"/usr/lib/node_modules/@*",
			"/usr/local/lib/node_modules",
			"/usr/local/lib/node_modules/@*",
			"@home/.nvm/versions/node/*/lib/node_modules",
			"@home/.nvm/versions/node/*/lib/node_modules/@*",
			"@home/.npm-global/lib/node_modules",
			"@home/.npm-global/lib/node_modules/@*",
			"@home/.nvm/versions/node",
			"@home/.local/share/pnpm/global",
			"@home/.local/share/pnpm/global/v11",
			"@home/.local/share/pipx/venvs",
			"@home/.local/share/pipx/venvs/*/lib",
			"@home/.local/share/pipx/venvs/*/lib/python3.*/site-packages",
			"/opt/pipx/venvs",
			"/opt/pipx/venvs/*/lib",
			"/opt/pipx/venvs/*/lib/python3.*/site-packages",
			"@home/go/bin",
		},
	}
}
