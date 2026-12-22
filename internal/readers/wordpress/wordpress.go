package wordpress

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

// Discovery binds Read to the WordPress extensions in the existing inventory.
func Slot() contract.Spec {
	return contract.Spec{
		Family: "wordpress", Group: "cms", Kind: "cms_extensions", Target: "cms:wordpress",
		Files: []string{
			"@app/wp-includes/version.php",
			"@app/wp-content/plugins/*/*.php",
			"@app/wp-content/plugins/*.php",
			"@app/wp-content/themes/*/style.css",
		},
		Dirs: []string{
			"@app/wp-content/plugins",
			"@app/wp-content/plugins/*",
			"@app/wp-content/themes",
		},
	}
}
