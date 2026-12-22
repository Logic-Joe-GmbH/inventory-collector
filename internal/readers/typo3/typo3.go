package typo3

import (
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cmscommon"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func Slot() contract.Spec {
	return contract.Spec{
		Family: "typo3", Group: "cms", Kind: "cms_extensions", Target: "cms:typo3",
		Read: read,
		Files: []string{
			"@app/typo3/sysext/core/ext_emconf.php",
			"@app/typo3_src/typo3/sysext/core/ext_emconf.php",
			"@app/typo3_src-[0-9]*/typo3/sysext/core/ext_emconf.php",
			"@app/public/typo3conf/ext/*/ext_emconf.php",
			"@app/typo3conf/ext/*/ext_emconf.php",
			"@app/composer.lock",
		},
		Dirs: []string{
			"@app/typo3conf/ext",
			"@app/public/typo3conf/ext",
		},
	}
}

func read(in contract.Input) contract.Result {
	return cmscommon.Run(in, "typo3", func(s *cmscommon.Scan) {
		managed := make(map[string]bool)
		var core string
		locked := s.Lock(func(p cmscommon.Package) {
			if p.Name == "typo3/cms-core" {
				core = p.Version
			}
			metadata, _ := p.Extra["typo3/cms"].(map[string]any)
			extension, _ := metadata["extension-key"].(string)
			if p.Kind == "typo3-cms-extension" || extension != "" {
				_, project, _ := strings.Cut(p.Name, "/")
				managed[strings.ReplaceAll(project, "-", "_")] = true
				managed[strings.ToLower(p.Installer)] = true
				if cmscommon.Key(extension) {
					managed[strings.ToLower(extension)] = true
				}
			}
		})
		if locked && core != "" {
			s.Core(core)
		} else {
			var version string
			if s.Read("typo3/sysext/core/ext_emconf.php", cmscommon.Head, false, func(data []byte) bool {
				version = cmscommon.ArrayVersion(data)
				return version != ""
			}) {
				s.Core(version)
			}
		}
		if !locked {
			return
		}
		left := 1000
		for _, base := range []string{"typo3conf/ext", "public/typo3conf/ext"} {
			s.Each(base, false, left, func(key string) {
				left--
				if !cmscommon.Key(key) {
					s.Skip(1)
					return
				}
				if managed[strings.ReplaceAll(strings.ToLower(key), "-", "_")] {
					return
				}
				var version string
				if s.Read(base+"/"+key+"/ext_emconf.php", cmscommon.Head, true, func(data []byte) bool {
					version = cmscommon.ArrayVersion(data)
					return version != ""
				}) {
					s.Extension("plugins", key, version)
				}
			})
		}
	})
}
