// Package containers reconciles the list helper's canonical output with independently
// observed groups. Only the explicit Target projection crosses the boundary.
package containers

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	slot "github.com/logic-joe-gmbh/inventory-collector/internal/readers/containers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const maxList = 2 << 20

type list struct {
	Version     int        `json:"version"`
	Generation  string     `json:"generation"`
	CollectedAt string     `json:"collected_at"`
	StartedAt   string     `json:"started_at,omitempty"`
	Status      string     `json:"status"`
	Error       string     `json:"error,omitempty"`
	Count       int        `json:"count"`
	Instances   []instance `json:"instances"`
}

type instance struct {
	ID       string    `json:"id"`
	Image    string    `json:"image"`
	Scope    string    `json:"image_scope"`
	ImageID  string    `json:"image_id"`
	Identity placement `json:"identity"`
	Verified bool      `json:"name_verified"`
}

type placement struct {
	Kind    string `json:"kind"`
	Reason  string `json:"reason,omitempty"`
	Project string `json:"project,omitempty"`
	Role    string `json:"role,omitempty"`
	UUID    string `json:"uuid,omitempty"`
	Preview string `json:"pull_request_id,omitempty"`
}

// Same vocabulary as cmd/inventory-container-list/identity.go. The helper is
// a separate executable, never imported (or invoked) by discovery.
const hostPart = "[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
const registry = "(?:" + hostPart + "(?:[.]" + hostPart + ")*(?::[0-9]+)?/)?"
const part = "[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"

var reference = regexp.MustCompile("^" + registry + part + "(?:/" + part + ")*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$")
var nameless = regexp.MustCompile("^(?:sha256:)?[0-9a-fA-F]{12,}$")
var project = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,62}$")
var role = regexp.MustCompile("^[A-Za-z0-9._-]{1,63}$")
var uuid = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
var preview = regexp.MustCompile("^(0|[1-9][0-9]{0,18})$")
var generation = regexp.MustCompile("^[a-f0-9]{32}$")
var id = regexp.MustCompile("^[a-f0-9]{64}$")
var imageID = regexp.MustCompile("^sha256:[a-f0-9]{64}$")

func (c instance) valid() bool {
	if !id.MatchString(c.ID) || !imageID.MatchString(c.ImageID) || !c.validImage() {
		return false
	}
	p := c.Identity
	switch p.Kind {
	case "identity_unknown":
		return !c.Verified && (p.Reason == "compose_oneoff" || p.Reason == "unproven") && p == (placement{Kind: p.Kind, Reason: p.Reason})
	case "compose":
		return project.MatchString(p.Project) && role.MatchString(p.Role) && p == (placement{Kind: p.Kind, Project: p.Project, Role: p.Role})
	case "database", "application", "service":
		return c.Verified && p.Reason == "" && p.Project == "" && role.MatchString(p.Role) && uuid.MatchString(p.UUID) &&
			preview.MatchString(p.Preview) && (p.Kind != "database" || p.Role == "database")
	}
	return false
}

func (c instance) validImage() bool {
	s := c.Image
	if c.Scope == "unnamed" {
		return s == ""
	}
	if len(s) == 0 || len(s) > 255 || strings.HasPrefix(s, "sha256:") || nameless.MatchString(s) ||
		strings.HasPrefix(strings.TrimPrefix(c.ImageID, "sha256:"), strings.ToLower(s)) || !reference.MatchString(s) {
		return false
	}
	host, _, qualified := strings.Cut(s, "/")
	if qualified {
		if _, port, ok := strings.Cut(host, ":"); ok {
			n, err := strconv.ParseUint(port, 10, 16)
			if err != nil || n == 0 {
				return false
			}
		}
		switch host {
		case "docker.io", "ghcr.io", "quay.io", "registry.k8s.io":
			return c.Scope == "registry"
		}
	}
	return c.Scope == "local"
}

// Before decoding into a slice, bound nesting, token length and row count.
// The list helper emits only ASCII tokens without escapes. Whitespace is not canonical.
func bounded(b []byte) bool {
	depth, start, rows := 0, -1, 0
	for i, c := range b {
		if c < 32 || c > 126 || c == '\\' {
			return false
		}
		if start >= 0 {
			if i-start > 256 {
				return false
			}
			if c == '"' {
				start = -1
			}
			continue
		}
		switch c {
		case '"':
			start = i
		case '[', '{':
			depth++
			if depth > 4 || depth == 2 && c != '[' || depth != 2 && c != '{' {
				return false
			}
			if depth == 3 {
				rows++
			}
		case ']', '}':
			depth--
			if depth < 0 {
				return false
			}
		case ',':
			if depth == 2 && (i == 0 || b[i-1] != '}') {
				return false
			}
		default:
			if depth == 2 {
				return false
			}
		}
		if rows > 10000 {
			return false
		}
	}
	return depth == 0 && start < 0
}

func parse(data []byte, now time.Time) (list, string) {
	var s list
	if len(data) > maxList {
		return list{}, "too_large"
	}
	if !bounded(data) || json.Unmarshal(data, &s) != nil || s.Version != 2 || s.Instances == nil ||
		s.Count != len(s.Instances) || !generation.MatchString(s.Generation) {
		return list{}, "invalid"
	}
	encoded, err := json.Marshal(s)
	stamp, e := time.ParseInLocation(time.RFC3339Nano, s.CollectedAt, time.UTC)
	if err != nil || !bytes.Equal(encoded, data) || e != nil || stamp.UTC().Format(time.RFC3339Nano) != s.CollectedAt || stamp.After(now) {
		return list{}, "invalid"
	}
	// A complete v2 list without a start predates the measurement proof.
	// Its completion time cannot establish when enumeration began.
	if s.Status == "complete" {
		started, err := time.ParseInLocation(time.RFC3339Nano, s.StartedAt, time.UTC)
		if err != nil || started.IsZero() || started.After(stamp) || started.UTC().Format(time.RFC3339Nano) != s.StartedAt {
			return list{}, "invalid"
		}
		stamp = started
	} else if s.StartedAt != "" {
		return list{}, "invalid"
	}
	if now.Sub(stamp) > 10*time.Minute {
		return list{}, "stale"
	}
	if s.Status == "partial" && s.Count == 0 && slices.Contains([]string{"incomplete", "first_failed", "image_failed", "unconfirmed", "timeout", "invalid", "output_failed"}, s.Error) {
		return s, "partial"
	}
	if s.Status != "complete" || s.Error != "" {
		return list{}, "invalid"
	}
	last := ""
	for _, c := range s.Instances {
		if c.ID <= last || !c.valid() {
			return list{}, "invalid"
		}
		last = c.ID
	}
	return s, "read"
}

func load(in contract.Input, owner uint32) (list, string) {
	if owner == 0 || in.Now.IsZero() {
		return list{}, "invalid"
	}
	dir, err := in.Files.Stat(slot.Directory)
	if err != nil {
		return list{}, failure(err)
	}
	if dir.Mode != fs.ModeDir|0750 || dir.UID != owner {
		return list{}, "invalid"
	}
	var out list
	status := "invalid"
	err = in.Files.WithFile(slot.List, contract.Limits{Read: maxList, Memory: 8 * maxList}, func(f contract.File) error {
		info := f.Info()
		if info.Mode != 0640 || info.UID != owner || info.Nlink != 1 || f.Resolved() != slot.List || info.Size <= 0 ||
			info.ModTime.IsZero() || info.ModTime.After(in.Now) {
			return nil
		}
		if info.Size > maxList {
			status = "too_large"
			return nil
		}
		if in.Now.Sub(info.ModTime) > 10*time.Minute {
			status = "stale"
			return nil
		}
		data, err := contract.ReadAll(f, maxList)
		if err != nil {
			return err
		}
		out, status = parse(data, in.Now)
		return nil
	})
	if err != nil {
		return list{}, failure(err)
	}
	return out, status
}

func failure(err error) string {
	switch {
	case errors.Is(err, contract.ErrNotExist):
		return "not_collected"
	case errors.Is(err, contract.ErrBudget):
		return "truncated"
	case errors.Is(err, contract.ErrTooLarge):
		return "too_large"
	case errors.Is(err, fsaccess.ErrHardlink), errors.Is(err, contract.ErrDenied):
		return "invalid"
	}
	return "unreadable"
}

func (s list) same(next list) bool {
	return s.Status == "complete" && next.Status == "complete" && slices.Equal(s.Instances, next.Instances) &&
		(s.Generation != next.Generation || s.CollectedAt == next.CollectedAt && s.StartedAt == next.StartedAt)
}
