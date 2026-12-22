package cmscommon_test

import (
	"bytes"
	"encoding/json"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type tree map[string]string

type fixture struct {
	contract.View
	contract.Meter
	t          *testing.T
	spec       contract.Spec
	files      tree
	closeError string
	exhausted  bool
}

type file struct {
	*strings.Reader
	name string
}

func (f file) Resolved() string    { return f.name }
func (f file) Info() fsaccess.Info { return fsaccess.Info{Size: f.Size()} }
func (f file) ReadAll(limit int64) ([]byte, error) {
	if f.Size() > limit {
		return nil, contract.ErrTooLarge
	}
	b := make([]byte, f.Size())
	if len(b) > 0 {
		_, err := f.Read(b)
		return b, err
	}
	return b, nil
}

func (v *fixture) Active() bool         { return !v.exhausted }
func (v *fixture) Reserve(n int64) bool { return v.Active() && n > 0 && n <= 128<<20 }
func (v *fixture) Release(int64)        {}

const app = "/home/bait/site"

func (v *fixture) check(name string, patterns []string) string {
	v.t.Helper()
	for _, pattern := range patterns {
		if ok, _ := path.Match(strings.Replace(pattern, "@app", app, 1), name); ok {
			return strings.TrimPrefix(name, app+"/")
		}
	}
	v.t.Fatal("access outside the declared paths")
	return ""
}

func (v *fixture) WithFile(name string, limits contract.Limits, read func(contract.File) error) error {
	// Check before existence or permission checks. Even a failed open is a failure.
	if fsaccess.DeniedName(name, true) || path.Base(name) == "cmdline" || path.Base(name) == "environ" {
		v.t.Fatal("attempt to open bait")
	}
	key := v.check(name, v.spec.Files)
	want := int64(8192)
	if strings.HasSuffix(key, ".xml") || strings.HasSuffix(key, ".json") {
		want = 256 << 10
	}
	if key == "composer.lock" {
		want = 8 << 20
	}
	memory := want
	if v.spec.Family == "firstspirit" {
		if !strings.HasPrefix(key, "server/lib-isolated/fs-isolated-server") && !strings.HasPrefix(key, "data/modules/") {
			v.t.Fatal("opened forbidden FirstSpirit file")
		}
		want, memory = 512<<20, 17<<20
	}
	if limits.Read != want || limits.Memory < memory || limits.Checksum {
		v.t.Fatal("invalid limits")
	}
	body, ok := v.files[key]
	if !ok {
		return contract.ErrNotExist
	}
	f := file{strings.NewReader(body), name}
	err := read(f)
	if f.Size()-int64(f.Len()) > want {
		v.t.Fatal("read beyond limit")
	}
	if key == v.closeError {
		return contract.ErrUnreadable
	}
	return err
}

func (v *fixture) ReadDir(name string) ([]string, error) {
	dir := v.check(name, v.spec.Dirs)
	entries := make(map[string]bool)
	for key := range v.files {
		if rel, ok := strings.CutPrefix(key, dir+"/"); ok {
			first, _, _ := strings.Cut(rel, "/")
			if !fsaccess.DeniedName(first, true) {
				entries[first] = true
			}
		}
	}
	var result []string
	for key := range entries {
		result = append(result, key)
	}
	if len(result) == 0 {
		return nil, contract.ErrNotExist
	}
	slices.Sort(result)
	return result, nil
}

func (v *fixture) run(hidden bool) contract.Result {
	return v.collect(hidden, hidden)
}

func (v *fixture) collect(hidden, container bool) contract.Result {
	policy, err := identity.New(bytes.Repeat([]byte{7}, 32), identity.Options{NoNames: hidden})
	if err != nil {
		v.t.Fatal(err)
	}
	slot := identity.Host
	if container {
		slot = identity.SlotKey(strings.Repeat("a", 64))
	}
	got := v.spec.Read(contract.Input{Files: v, Budget: v, Names: policy, Slot: slot, Application: app, ApplicationKey: "site", CMSComposer: true})
	encoded, err := json.Marshal(got)
	if err != nil || bytes.Contains(bytes.ToLower(encoded), []byte("bait")) || bytes.Contains(encoded, []byte("/home/")) {
		v.t.Fatal("data outside the allowlist")
	}
	return got
}

func run(t *testing.T, spec contract.Spec, data tree) contract.Result {
	t.Helper()
	v := &fixture{t: t, spec: spec, files: data}
	got := v.run(false)
	if !reflect.DeepEqual(got, v.collect(false, true)) {
		t.Fatal("different facts in a container")
	}
	return got
}

// Compare the entire result, including every property and every empty field.
func golden(t *testing.T, spec contract.Spec, data tree, key, place string) {
	t.Helper()
	for _, name := range []string{"AdditionalConfiguration.php", "additional.php", "settings.local.php", "config.php", "LocalConfiguration.php", "settings.php", "env.php", "configuration.php", "wp-config.php", ".env", "auth.json", "credentials", "cmdline", "environ"} {
		data[name] = "BAIT"
		for file := range data {
			if strings.Contains(file, "/") {
				data[path.Dir(file)+"/"+name] = "BAIT"
			}
		}
	}
	system := spec.Family
	ref := "app:site/cms/" + system
	kind := "plugin"
	if place == "themes" {
		kind = "theme"
	}
	want := contract.Result{Status: "read", Components: []contract.Component{{
		Name: system, BOMRef: ref, Version: "5.2.1", Type: "application",
		Properties: []contract.Property{{Name: "secmon:cms", Value: system}, {Name: "secmon:cms-role", Value: "core"}},
		Components: []contract.Component{{
			Name: key, BOMRef: ref + "/" + place + "/" + key, Type: "library", Version: "1.2.3",
			Properties: []contract.Property{
				{Name: "secmon:cms", Value: system}, {Name: "secmon:extension-kind", Value: kind},
				{Name: "secmon:extension-key", Value: key}, {Name: "secmon:extension-place", Value: place},
				{Name: "secmon:extension-header", Value: "true"},
			},
		}},
	}}}
	if got := run(t, spec, data); !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected golden, status %s, skipped %d", got.Status, got.Skipped)
	}
	if got := run(t, spec, tree{}); got.Status != "absent" || len(got.Components) != 0 {
		t.Fatal("empty installation")
	}
	v := &fixture{t: t, spec: spec, files: data}
	var previous string
	for _, container := range []bool{false, true} {
		got := v.collect(true, container)
		if got.Status != "read" || len(got.Components) != 1 || len(got.Components[0].Components) != 1 {
			t.Fatal("private inventory missing")
		}
		hidden := got.Components[0].Components[0].Name
		if len(hidden) != 64 || strings.Trim(hidden, "0123456789abcdef") != "" || hidden == previous {
			t.Fatal("expected slot-specific opaque identity")
		}
		previous = hidden
		ext := &want.Components[0].Components[0]
		ext.Name, ext.BOMRef, ext.Properties[2].Value = hidden, ref+"/"+place+"/"+hidden, hidden
		if !reflect.DeepEqual(got, want) {
			t.Fatal("private key, reference or version mismatch")
		}
	}
	v.exhausted = true
	if got := v.run(false); got.Status != "truncated" || got.Skipped == 0 {
		t.Fatal("budget")
	}
}

func gap(t *testing.T, spec contract.Spec, data tree) {
	t.Helper()
	got := run(t, spec, data)
	if got.Status != "partial" && (got.Status != "truncated" || got.Skipped == 0) {
		t.Fatalf("expected gap, got %s", got.Status)
	}
	for _, c := range got.Components {
		if c.Version != "" && c.Version != "5.2.1" {
			t.Fatal("unproven core or extension version")
		}
		for _, ext := range c.Components {
			if ext.Version != "" {
				t.Fatal("unproven extension version")
			}
		}
	}
}
