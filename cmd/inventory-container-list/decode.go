package main

import (
	"io"
	"regexp"
	"strings"
)

type container struct {
	instance
	labels
}

// Exact keys only. A case variant must not turn a suspect field into
// absence, in particular a database preview or an inherited image label.
func (p *parser) fields(accept func(string) bool, allowed ...string) {
	p.object(func(key string) {
		if !accept(key) {
			for _, name := range allowed {
				require(!strings.EqualFold(name, key))
			}
			p.skip()
		}
	})
}

func (p *parser) checked(pattern *regexp.Regexp) string {
	s := p.value()
	require(pattern.MatchString(s))
	return s
}

const compose = "com.docker.compose."

func (p *parser) readLabels(l *labels, homes homeSet) {
	p.fields(func(key string) bool {
		switch key {
		case compose + "project":
			l.project = p.checked(project)
		case compose + "service":
			l.service = p.checked(service)
		case compose + "config-hash":
			l.hash = p.checked(containerID)
		case compose + "container-number":
			l.number = p.checked(number)
		case compose + "oneoff":
			l.oneoff = p.checked(oneoff)
		case compose + "project.working_dir":
			dir := p.token('"').String()
			require(len(dir) <= 4096)
			l.hasDir, l.safeDir = true, homes.eligibleDir(dir)
		case "coolify.applicationUuid":
			l.app = p.checked(uuid)
		case "coolify.serviceUuid":
			l.stack = p.checked(uuid)
		case "coolify.databaseUuid":
			l.database = p.checked(uuid)
		case "coolify.applicationId":
			l.legacy = p.checked(legacy)
		case "coolify.pullRequestId":
			l.preview = p.checked(preview)
		default:
			return false
		}
		return true
	}, compose+"project", compose+"service", compose+"config-hash", compose+"container-number", compose+"oneoff", compose+"project.working_dir",
		"coolify.applicationUuid", "coolify.serviceUuid", "coolify.databaseUuid", "coolify.applicationId", "coolify.pullRequestId")
}

func containers(r io.Reader, rows *[]container, homes homeSet) bool {
	return parse(r, func(p *parser) {
		seen := make(map[string]bool)
		p.array(func() {
			var c container
			p.fields(func(key string) bool {
				switch key {
				case "Id":
					c.ID = p.checked(containerID)
				case "ImageID":
					c.ImageID = p.checked(imageID)
				case "Image":
					c.Image = p.value()
				case "Labels":
					p.readLabels(&c.labels, homes)
				default:
					return false
				}
				return true
			}, "Id", "ImageID", "Image", "Labels")
			c.ImageScope = imageScope(c.Image, c.ImageID)
			require(c.ID != "" && c.ImageID != "" && c.ImageScope != "" && !seen[c.ID])
			if c.ImageScope == "unnamed" {
				c.Image = ""
			}
			seen[c.ID] = true
			*rows = append(*rows, c)
		})
	})
}

func imageLabels(r io.Reader, l *labels) bool {
	return parse(r, func(p *parser) {
		found := false
		p.fields(func(key string) bool {
			if key != "Config" {
				return false
			}
			// Docker 28.0.4 emits null here for an image with no labels.
			// Docker 29 omits the field. Config itself must be an object.
			found = true
			p.fields(func(key string) bool {
				if key != "Labels" {
					return false
				}
				if p.PeekKind() == 'n' {
					p.token('n')
				} else {
					p.readLabels(l, nil)
				}
				return true
			}, "Labels")
			return true
		}, "Config")
		require(found)
	})
}
