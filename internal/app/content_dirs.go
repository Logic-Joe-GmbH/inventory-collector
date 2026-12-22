package app

import (
	"github.com/logic-joe-gmbh/inventory-collector/internal/cms"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/discover"
)

// remedyOf: what the operator can do about the reasons of an installation of WordPress.
func remedyOf(reasons []string) string {
	for _, reason := range reasons {
		switch reason {
		case cms.ReasonLinkOutside, cms.ReasonNoContentDir, cms.ReasonTwoContentDirs:
			return "; remedy: name the content directory in cms_content_dirs"
		case cms.ReasonContentDirUnused:
			return "; remedy: correct or remove the entry of cms_content_dirs"
		}
	}
	return ""
}

// contentDirText: an entry of cms_content_dirs as the configuration writes it.
func contentDirText(entry config.ContentDir) string {
	if entry.Root == "" {
		return entry.Content
	}
	return entry.Content + " (root " + entry.Root + ")"
}

// contentDirWhy: why an entry of cms_content_dirs had no effect.
func contentDirWhy(status string) string {
	switch status {
	case discover.ContentDirNotFound:
		return "it is missing, not a directory, or a link the discovery cannot follow"
	case discover.ContentDirNoInstallation:
		return "no link of an installation ends in it and it belongs to no installation of WordPress; a content directory no link leads to is named as a pair with its root"
	case discover.ContentDirAmbiguous:
		return "the root of the pair meets more than one installation; name the root of WordPress itself"
	case discover.ContentDirCMSOff:
		return "discovery_cms_off is set"
	}
	return status
}
