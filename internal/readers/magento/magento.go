package magento

import (
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cmscommon"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func Slot() contract.Spec {
	return contract.Spec{
		Family: "magento", Group: "cms", Kind: "cms_extensions", Target: "cms:magento",
		Read: read,
		Files: []string{
			"@app/composer.lock",
			"@app/app/code/*/*/composer.json",
			"@app/app/code/*/*/etc/module.xml",
		},
		Dirs: []string{
			"@app/app/code",
			"@app/app/code/*",
		},
	}
}

var product = regexp.MustCompile(`^magento/product-[a-z0-9-]+-edition$`)

func read(in contract.Input) contract.Result {
	return cmscommon.Run(in, "magento", func(s *cmscommon.Scan) {
		managed := make(map[string]bool)
		var versions []string
		if !s.Lock(func(p cmscommon.Package) {
			if product.MatchString(p.Name) {
				versions = append(versions, p.Version)
			}
			managed[p.Name] = true
		}) {
			return
		}
		if len(versions) > 0 {
			version := versions[0]
			for _, other := range versions[1:] {
				if other != version {
					version = ""
				}
			}
			s.Core(version)
		}
		const base = "app/code"
		left := 1000
		s.Each(base, false, 1000, func(vendor string) {
			if !cmscommon.Key(vendor) {
				s.Skip(1)
				return
			}
			s.Each(base+"/"+vendor, true, left, func(module string) {
				left--
				if !cmscommon.Key(module) || !cmscommon.Key(vendor+"_"+module) {
					s.Skip(1)
					return
				}
				readModule(s, managed, vendor, module)
			})
		})
	})
}

func readModule(s *cmscommon.Scan, managed map[string]bool, vendor, module string) {
	dir := "app/code/" + vendor + "/" + module
	var name, version string
	hasJSON, maskedJSON := s.Probe(dir+"/composer.json", cmscommon.Document, false, func(data []byte) bool {
		obj := s.Object(data)
		name, _ = obj["name"].(string)
		if !cmscommon.Coordinate(name) {
			return false
		}
		raw, _ := obj["version"].(string)
		version = cmscommon.Version(strings.TrimPrefix(raw, "v"))
		return true
	})
	// In a checkout the bundled modules can live in app/code/Magento.
	// Require both the vendor directory and Magento's own package namespace.
	if hasJSON && (managed[name] || vendor == "Magento" && strings.HasPrefix(name, "magento/module-")) {
		return
	}
	if version == "" {
		hasXML, maskedXML := s.Probe(dir+"/etc/module.xml", cmscommon.Document, false, func(data []byte) bool {
			version = s.XMLVersion(data, "config", "module", "setup_version")
			return version != ""
		})
		if !hasJSON && !hasXML {
			if !maskedJSON && !maskedXML {
				s.Gap()
			}
			return
		}
	}
	s.Extension("plugins", vendor+"_"+module, version)
}
