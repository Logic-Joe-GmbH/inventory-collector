package discover

import (
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
)

func TestFirstSpiritServerMarker(t *testing.T) {
	for _, name := range []string{"fs-isolated-server.jar", "fs-isolated-server-5.2.261119.jar"} {
		r := newRoot(t)
		r.file("/opt/site/server/lib-isolated/"+name, "BAIT")
		r.file("/opt/other/server/lib-isolated/wrapper-2026.11.jar", "BAIT")
		r.file("/opt/extra/server/lib-isolated/fs-install-2026.11.jar", "BAIT")
		r.file("/opt/site/conf/fs-database.conf", "BAIT")
		for _, off := range []bool{false, true} {
			result, files := r.find(Options{CMSOff: off, AppsOff: true})
			if off && len(result.Applications) != 0 || !off && (len(result.Applications) != 1 || result.Applications[0].Dir != "/opt/site") {
				t.Fatal("server marker", off, len(result.Applications))
			}
			for _, opened := range files.Opened() {
				if strings.HasSuffix(opened, ".jar") || strings.HasSuffix(opened, "fs-database.conf") {
					t.Fatal("discovery opened the marker or a forbidden file")
				}
			}
		}
	}
}

func TestCMSReaderReleaseValidation(t *testing.T) {
	for _, tc := range []struct {
		system, version string
		want            bool
	}{
		{"drupal", "8.x-1.23", true},
		{"drupal", "8.x-2.0-rc1", true},
		{"drupal", "8.x-2.0-beta1", true},
		{"drupal", "8.x-2.", false},
		{"firstspirit", "1.2.3", true},
		{"firstspirit", "8.x-1.23", false},
	} {
		prefix := "app:site/cms/" + tc.system + "/"
		child := bom.Component{
			BOMRef: prefix + "plugins/BasicWorkflows", Name: "BasicWorkflows", Type: "library", Version: tc.version,
			Properties: []bom.Property{
				{Name: detect.PropCMS, Value: tc.system},
				{Name: detect.PropExtensionKind, Value: "plugin"},
				{Name: detect.PropExtensionKey, Value: "BasicWorkflows"},
				{Name: detect.PropExtensionPlace, Value: "plugins"},
				{Name: detect.PropExtensionHeader, Value: "true"},
			},
		}
		if validChild(child, tc.system, prefix, map[string]bool{}, true, false) != tc.want {
			t.Fatal("module release", tc.system, tc.version)
		}
		child.Type, child.BOMRef, child.Name = "application", strings.TrimSuffix(prefix, "/"), tc.system
		child.Properties = []bom.Property{{Name: detect.PropCMS, Value: tc.system}, {Name: detect.PropCMSRole, Value: "core"}}
		if validChild(child, tc.system, prefix, map[string]bool{}, true, false) != (tc.version == "1.2.3") {
			t.Fatal("core release", tc.system, tc.version)
		}
	}
}
