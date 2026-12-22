package shopware

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

// Discovery binds Read to the Shopware extensions in the existing inventory.
func Slot() contract.Spec {
	return contract.Spec{
		Family: "shopware", Group: "cms", Kind: "cms_extensions", Target: "cms:shopware",
		Files: []string{
			"@app/custom/plugins/*/composer.json",
		},
		Dirs: []string{
			"@app/custom/plugins",
		},
	}
}
