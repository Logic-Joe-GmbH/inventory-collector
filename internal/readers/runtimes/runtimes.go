package runtimes

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

func Slot() contract.Spec {
	spec := contract.Spec{
		Read:   read,
		Family: "runtimes", Group: "runtimes", Kind: "runtimes", Target: "runtimes",
		Files: []string{
			"/usr/local/include/php/main/php_version.h",
			"/usr/local/include/node/node_version.h",
			"/usr/local/include/python3.*/patchlevel.h",
			"/opt/*/include/php/main/php_version.h",
			"/opt/*/include/node/node_version.h",
			"/opt/*/include/python3.*/patchlevel.h",
			"/opt/*/*/include/php/main/php_version.h",
			"/opt/*/*/include/node/node_version.h",
			"/opt/*/*/include/python3.*/patchlevel.h",
			"@home/.nvm/versions/node/*/include/node/node_version.h",
			"@home/.pyenv/versions/*/include/python3.*/patchlevel.h",
			"/opt/*/release",
			"/opt/java/openjdk/release",
			"/usr/local/*/release",
			"/usr/lib/jvm/*/release",
		},
		Dirs: []string{
			"/opt",
			"/opt/*",
			"/usr/local",
			"/usr/lib/jvm",
			"/usr/local/include",
			"/opt/*/include",
			"/opt/*/*/include",
			"@home/.nvm/versions/node",
			"@home/.pyenv/versions",
			"@home/.pyenv/versions/*/include",
		},
	}
	// Only after a matching header. Stat checks device/inode for service
	// deduplication, never use a binary as version evidence.
	for _, root := range []string{"/usr/local", "/opt/*", "/opt/*/*"} {
		spec.SideFiles = append(spec.SideFiles, root+"/sbin/php-fpm")
		for _, name := range []string{"php", "node", "python3", "python3.*"} {
			spec.SideFiles = append(spec.SideFiles, root+"/bin/"+name)
		}
	}
	spec.SideFiles = append(spec.SideFiles,
		"@home/.nvm/versions/node/*/bin/node", "@home/.pyenv/versions/*/bin/python3",
		"@home/.pyenv/versions/*/bin/python3.*", "/opt/*/bin/java", "/opt/java/openjdk/bin/java",
		"/usr/local/*/bin/java", "/usr/lib/jvm/*/bin/java")
	return spec
}
