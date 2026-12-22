package java

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

func Slot() contract.Spec {
	return contract.Spec{
		Read:   read,
		Family: "java", Group: "runtimes", Kind: "java_archives", Target: "java_archives",
		Files: []string{
			"@app/*.jar",
			"@app/*.war",
			"@app/*.ear",
			"/opt/*/webapps/*.jar",
			"/opt/*/webapps/*.war",
			"/opt/*/webapps/*.ear",
			"/var/lib/tomcat*/webapps/*.jar",
			"/var/lib/tomcat*/webapps/*.war",
			"/var/lib/tomcat*/webapps/*.ear",
		},
		Dirs: []string{
			"/opt",
			"/var/lib",
			"@app",
			"/opt/*/webapps",
			"/var/lib/tomcat*/webapps",
		},
		// Keep launcher-dependent paths separate: a top-level alias
		// cannot grant access to this layout without a verified launcher.
		SideFiles: []string{"@app/lib/boot/*.jar", "@app/lib/main/*.jar", "@app/app/*.jar"},
		SideDirs:  []string{"@app/lib/boot", "@app/lib/main", "@app/app"},
	}
}
