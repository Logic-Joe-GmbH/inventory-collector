package joomla

import (
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/cmscommon"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func Slot() contract.Spec {
	return contract.Spec{
		Family: "joomla", Group: "cms", Kind: "cms_extensions", Target: "cms:joomla",
		Read: read,
		Files: []string{
			"@app/libraries/src/Version.php",
			"@app/administrator/manifests/packages/*.xml",
			"@app/administrator/components/*/*.xml",
		},
		Dirs: []string{
			"@app/administrator/manifests/packages",
			"@app/administrator/components",
			"@app/administrator/components/*",
		},
	}
}

var major = regexp.MustCompile(`^(?:public\s+)?const\s+MAJOR_VERSION\s*=\s*([0-9]{1,5})\s*;$`)
var minor = regexp.MustCompile(`^(?:public\s+)?const\s+MINOR_VERSION\s*=\s*([0-9]{1,5})\s*;$`)
var patch = regexp.MustCompile(`^(?:public\s+)?const\s+PATCH_VERSION\s*=\s*([0-9]{1,5})\s*;$`)

var extra = regexp.MustCompile(`^(?:public\s+)?const\s+EXTRA_VERSION\s*=\s*('[^']*')\s*;$`)

// Component identifiers from Joomla's installation/sql/mysql/base.sql
// and the bundled English package (3.10, 4.4, 5.4 and 6.0). Neither a name nor an author alone proves ownership.
func bundled(component, key, version string) bool {
	major, _, _ := strings.Cut(version, ".")
	if major != "3" && major != "4" && major != "5" && major != "6" {
		return false
	}
	switch component {
	case "":
		return key == "pkg_en-GB"
	case "com_search":
		return major == "3"
	case "com_guidedtours", "com_mails", "com_scheduler", "com_workflow", "com_wrapper":
		return major != "3"
	case "com_actionlogs", "com_admin", "com_ajax", "com_associations", "com_banners",
		"com_cache", "com_categories", "com_checkin", "com_config", "com_contact",
		"com_content", "com_contenthistory", "com_cpanel", "com_fields", "com_finder",
		"com_installer", "com_joomlaupdate", "com_languages", "com_login", "com_media",
		"com_menus", "com_messages", "com_modules", "com_newsfeeds", "com_plugins",
		"com_postinstall", "com_privacy", "com_redirect", "com_tags", "com_templates",
		"com_users":
		return true
	}
	return false
}

func read(in contract.Input) contract.Result {
	return cmscommon.Run(in, "joomla", func(s *cmscommon.Scan) {
		var coreVersion string
		if s.Read("libraries/src/Version.php", cmscommon.Head, false, func(data []byte) bool {
			coreVersion = cmscommon.Version(cmscommon.Literal(data, major) + "." +
				cmscommon.Literal(data, minor) + "." + cmscommon.Literal(data, patch))
			if strings.Contains(string(data), "EXTRA_VERSION") {
				suffix := cmscommon.Literal(data, extra)
				switch suffix {
				case "":
					coreVersion = ""
				case "''":
				default:
					coreVersion = cmscommon.Version(coreVersion + "-" + strings.ToLower(suffix[1:len(suffix)-1]))
				}
			}
			return coreVersion != ""
		}) {
			s.Core(coreVersion)
		}
		const packages = "administrator/manifests/packages"
		const components = "administrator/components"
		left := 1000
		manifests := func(dir, component string) {
			found := false
			listed := s.Each(dir, component != "", 1000, func(file string) {
				key, ok := strings.CutSuffix(file, ".xml")
				if !ok {
					return
				}
				// access.xml and config.xml are settings, except where the
				// component itself bears that name (notably com_config).
				if component != "" && (key == "access" || key == "config") && component != "com_"+key {
					return
				}
				found = true
				if left == 0 || !cmscommon.Key(key) {
					s.Skip(1)
					return
				}
				left--
				if component != "" {
					key = component
				}
				var version string
				core := false
				if s.Read(dir+"/"+file, cmscommon.Document, true, func(data []byte) bool {
					if bundled(component, key, coreVersion) && s.JoomlaProject(data) {
						core = true
						return true
					}
					version = s.XMLVersion(data, "extension", "version", "")
					return version != ""
				}) && !core {
					s.Extension("plugins", key, version)
				}
			})
			if listed && component != "" && !found {
				s.Gap()
			}
		}
		manifests(packages, "")
		s.Each(components, false, 1000, func(component string) {
			if component == "index.html" {
				return
			}
			if !cmscommon.Key(component) {
				s.Skip(1)
				return
			}
			manifests(components+"/"+component, component)
		})
	})
}
