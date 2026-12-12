// Command inventory-collector reports the software state of a host to the
// platform and can do nothing else: it opens no port, takes no commands and
// does not update itself.
package main

import (
	"os"

	"github.com/logic-joe-gmbh/inventory-collector/internal/app"
)

// version is set at build time (scripts/build.sh).
var version = "dev"

func main() {
	os.Exit(app.Run(app.RealEnv(os.Args[1:], version)))
}
