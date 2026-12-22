package main

import (
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Only these fields cross the local file boundary. In particular neither
// runtime evidence nor unverified labels are available as fallback keys.
type instance struct {
	ID           string   `json:"id"`
	Image        string   `json:"image"`
	ImageScope   string   `json:"image_scope"`
	ImageID      string   `json:"image_id"`
	Slot         identity `json:"identity"`
	NameVerified bool     `json:"name_verified"`
}

type identity struct {
	Kind    string `json:"kind"`
	Reason  string `json:"reason,omitempty"`
	Project string `json:"project,omitempty"`
	Role    string `json:"role,omitempty"`
	UUID    string `json:"uuid,omitempty"`
	Preview string `json:"pull_request_id,omitempty"`
}

type labels struct {
	project, service, hash, number, oneoff string
	app, stack, database, legacy, preview  string
	hasDir, safeDir                        bool
}

// Lexical provenance only. No path from Docker is opened or retained.
func (homes homeSet) eligibleDir(s string) bool {
	if homes == nil || !path.IsAbs(s) || path.Clean(s) != s || s == "/" || strings.ContainsAny(s, "\x00\r\n\\") {
		return false
	}
	for dir := s; dir != ""; dir = dir[:strings.LastIndexByte(dir, '/')] {
		if homes[dir] {
			return false
		}
	}
	for _, root := range []string{"/home", "/root", "/var/home", "/tmp", "/var/tmp", "/usr/tmp", "/run", "/var/run", "/dev/shm", "/media", "/mnt", "/Users", "/export/home", "/srv"} {
		if s == root || strings.HasPrefix(s, root+"/") {
			return false
		}
	}
	return true
}

func (l labels) coolify() bool {
	return l.app != "" || l.stack != "" || l.database != "" || l.legacy != "" || l.preview != ""
}

func identify(c, image labels) identity {
	gap := identity{Kind: "identity_unknown", Reason: "unproven"}
	if c.oneoff == "True" {
		gap.Reason = "compose_oneoff"
		return gap
	}
	// A suspect key is never absence (especially for database previews).
	if image.coolify() {
		return gap
	}
	pair := c.project != "" && c.service != ""
	if image.project != "" || image.service != "" {
		pair = pair && c.hash != "" && c.number != "" && image.hash == "" && image.number == ""
	}
	if !c.coolify() {
		if pair {
			return identity{Kind: "compose", Project: c.project, Role: c.service}
		}
		return gap
	}
	// No local proof for the numeric legacy form. Do not mix resources.
	if c.legacy != "" {
		return gap
	}
	if c.database != "" && c.app == "" && c.stack == "" {
		if c.preview == "" {
			c.preview = "0"
		}
		return identity{Kind: "database", UUID: c.database, Role: "database", Preview: c.preview}
	}
	if c.database != "" || !pair || c.preview == "" || (c.app == "") == (c.stack == "") {
		return gap
	}
	if c.app != "" {
		return identity{Kind: "application", UUID: c.app, Role: c.service, Preview: c.preview}
	}
	return identity{Kind: "service", UUID: c.stack, Role: c.service, Preview: c.preview}
}

const (
	hex64    = "[0-9a-f]{64}"
	hostPart = "[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
	registry = "(?:" + hostPart + "(?:[.]" + hostPart + ")*(?::[0-9]+)?/)?"
	part     = "[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
)

var (
	containerID = regexp.MustCompile("^" + hex64 + "$")
	imageID     = regexp.MustCompile("^sha256:" + hex64 + "$")
	nameless    = regexp.MustCompile("^(?:sha256:)?[0-9a-fA-F]{12,}$")
	reference   = regexp.MustCompile("^" + registry + part + "(?:/" + part + ")*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:" + hex64 + ")?$")
	project     = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,62}$")
	service     = regexp.MustCompile("^[A-Za-z0-9._-]{1,63}$")
	number      = regexp.MustCompile("^[1-9][0-9]{0,9}$")
	oneoff      = regexp.MustCompile("^(True|False)$")
	uuid        = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
	legacy      = regexp.MustCompile("^[1-9][0-9]{0,18}$")
	preview     = regexp.MustCompile("^(0|[1-9][0-9]{0,18})$")
)

// Only an explicit @sha256:... suffix is digest evidence. Treat ports,
// unqualified names and unknown registries as local even in names-on mode.
func imageScope(s, id string) string {
	if s == "" || len(s) > 255 {
		return ""
	}
	short := strings.TrimPrefix(s, "sha256:")
	if nameless.MatchString(s) || short != "" && strings.HasPrefix(strings.TrimPrefix(id, "sha256:"), strings.ToLower(short)) {
		return "unnamed"
	}
	if strings.HasPrefix(s, "sha256:") || !reference.MatchString(s) {
		return ""
	}
	host, _, qualified := strings.Cut(s, "/")
	if qualified {
		if _, port, found := strings.Cut(host, ":"); found {
			n, err := strconv.ParseUint(port, 10, 16)
			if err != nil || n == 0 {
				return ""
			}
		}
		switch host {
		case "docker.io", "ghcr.io", "quay.io", "registry.k8s.io":
			return "registry"
		}
	}
	return "local"
}
