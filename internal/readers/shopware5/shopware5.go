package shopware5

import (
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cmscommon"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func Slot() contract.Spec {
	return contract.Spec{
		Family: "shopware5", Group: "cms", Kind: "cms_extensions", Target: "cms:shopware5",
		Read: read,
		Files: []string{
			"@app/composer.lock",
			"@app/engine/Shopware/Kernel.php",
			"@app/custom/plugins/*/plugin.xml",
			"@app/engine/Shopware/Plugins/Community/*/*/plugin.json",
		},
		Dirs: []string{
			"@app/custom/plugins",
			"@app/engine/Shopware/Plugins/Community",
			"@app/engine/Shopware/Plugins/Community/*",
		},
	}
}

func read(in contract.Input) contract.Result {
	return cmscommon.Run(in, "shopware5", func(s *cmscommon.Scan) {
		managed := make(map[string]bool)
		var core string
		locked := s.Lock(func(p cmscommon.Package) {
			if p.Name == "shopware/shopware" {
				core = p.Version
			}
			switch p.Kind {
			case "shopware-plugin", "shopware-backend-plugin", "shopware-core-plugin", "shopware-frontend-plugin":
				_, project, _ := strings.Cut(p.Name, "/")
				managed[project] = true
				managed[strings.ToLower(p.Installer)] = true
			}
		})
		if locked && core != "" {
			s.Core(core)
		} else {
			var version string
			if s.Read("engine/Shopware/Kernel.php", cmscommon.Head, false, func(data []byte) bool {
				version = cmscommon.ArrayVersion(data)
				return version != ""
			}) {
				s.Core(version)
			}
		}
		// custom/plugins is shared with Shopware 6. Do not assign those
		// folders to a Shopware 5 installation without evidence of its core.
		if !locked {
			return
		}
		const community = "engine/Shopware/Plugins/Community"
		left := 300
		plugins := func(dir string, legacy bool) {
			s.Each(dir, legacy, left, func(key string) {
				left--
				if !cmscommon.Key(key) {
					s.Skip(1)
					return
				}
				if managed[strings.ToLower(key)] {
					return
				}
				var version string
				name := "plugin.xml"
				if legacy {
					name = "plugin.json"
				}
				if s.Read(dir+"/"+key+"/"+name, cmscommon.Document, true, func(data []byte) bool {
					if legacy {
						raw, _ := s.Object(data)["currentVersion"].(string)
						version = cmscommon.Version(raw)
					} else {
						version = s.XMLVersion(data, "plugin", "version", "")
					}
					return version != ""
				}) {
					s.Extension("custom-plugins", key, version)
				}
			})
		}
		if s.HasCore() {
			plugins("custom/plugins", false)
		}
		s.Each(community, false, 300, func(area string) {
			switch area {
			case "Backend", "Core", "Frontend":
				plugins(community+"/"+area, true)
			default:
				s.Skip(1)
			}
		})
	})
}
