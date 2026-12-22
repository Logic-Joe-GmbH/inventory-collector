package drupal

import (
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cmscommon"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func Slot() contract.Spec {
	return contract.Spec{
		Family: "drupal", Group: "cms", Kind: "cms_extensions", Target: "cms:drupal",
		Read: read,
		Files: []string{
			"@app/composer.lock",
			"@app/core/lib/Drupal.php",
			"@app/modules/contrib/*/*.info.yml",
			"@app/themes/contrib/*/*.info.yml",
			"@app/web/core/lib/Drupal.php",
			"@app/web/modules/contrib/*/*.info.yml",
			"@app/web/themes/contrib/*/*.info.yml",
		},
		Dirs: []string{
			"@app/modules/contrib",
			"@app/themes/contrib",
			"@app/modules/contrib/*",
			"@app/themes/contrib/*",
			"@app/web/modules/contrib",
			"@app/web/themes/contrib",
			"@app/web/modules/contrib/*",
			"@app/web/themes/contrib/*",
		},
	}
}

var coreLine = regexp.MustCompile(`^(?:public\s+)?const\s+VERSION\s*=\s*'([^']+)'\s*;$`)
var infoLine = regexp.MustCompile(`^version:[ \t]+('[^']+'|"[^"]+"|[^# \t]+)(?:[ \t]+#.*)?[ \t]*\r?$`)

func infoVersion(data []byte) string {
	var version string
	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(line, "version:") {
			continue
		}
		match := infoLine.FindStringSubmatch(line)
		if version != "" || match == nil {
			return ""
		}
		version = match[1]
		if len(version) >= 2 && (version[0] == '\'' || version[0] == '"') && version[0] == version[len(version)-1] {
			version = version[1 : len(version)-1]
		}
	}
	return cmscommon.ExtensionVersion("drupal", version)
}

func read(in contract.Input) contract.Result {
	return cmscommon.Run(in, "drupal", func(s *cmscommon.Scan) {
		managed := make(map[string]bool)
		var core string
		locked := s.Lock(func(p cmscommon.Package) {
			if p.Name == "drupal/core" {
				core = p.Version
			}
			if project, ok := strings.CutPrefix(p.Name, "drupal/"); ok {
				managed[project] = true
			}
			if p.Kind == "drupal-module" || p.Kind == "drupal-theme" {
				_, project, _ := strings.Cut(p.Name, "/")
				managed[project] = true
				managed[strings.ToLower(p.Installer)] = true
			}
		})
		if locked && core != "" {
			s.Core(core)
		}
		modules, themes := 1000, 300
		for _, root := range []string{"", "web/"} {
			var version string
			if !s.HasCore() && s.Read(root+"core/lib/Drupal.php", cmscommon.Head, false, func(data []byte) bool {
				version = cmscommon.Version(cmscommon.Literal(data, coreLine))
				return version != ""
			}) {
				s.Core(version)
			}
			if locked {
				contrib(s, managed, root+"modules/contrib", "plugins", &modules)
				contrib(s, managed, root+"themes/contrib", "themes", &themes)
			}
		}
	})
}

func contrib(s *cmscommon.Scan, managed map[string]bool, base, place string, limit *int) {
	s.Each(base, false, *limit, func(project string) {
		if !cmscommon.Key(project) {
			s.Skip(1)
			return
		}
		if managed[strings.ToLower(project)] {
			return
		}
		dir := base + "/" + project
		found := false
		listed := s.Each(dir, true, 256, func(file string) {
			key, ok := strings.CutSuffix(file, ".info.yml")
			if !ok {
				return
			}
			found = true
			if !cmscommon.Key(key) {
				s.Skip(1)
				return
			}
			if managed[strings.ToLower(key)] {
				return
			}
			if *limit == 0 {
				s.Skip(1)
				return
			}
			*limit--
			var version string
			if s.Read(dir+"/"+file, cmscommon.Head, true, func(data []byte) bool {
				version = infoVersion(data)
				return version != ""
			}) {
				s.Extension(place, key, version)
			}
		})
		if listed && !found {
			s.Gap()
		}
	})
}
