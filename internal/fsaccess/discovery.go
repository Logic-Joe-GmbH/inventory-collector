package fsaccess

import (
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// LockfileNames are the files the discovery looks for and copies; nothing else
// below an application is opened.
var LockfileNames = []string{"composer.lock", "package-lock.json", "pnpm-lock.yaml"}

// AdditionalLockfileNames are for the new readers only. The existing finder
// and its copy/load format only understand the three legacy kinds above.
var AdditionalLockfileNames = []string{
	"yarn.lock", "bun.lock", "bun.lockb",
	"poetry.lock", "uv.lock", "Pipfile.lock", "requirements.txt",
}

// IsLockfileName also covers named requirements files. The two fixed installed
// manifests are relative paths, never permission to read an arbitrary installed.json.
func IsLockfileName(name string) bool {
	return isLockfileName(name) || slices.Contains(AdditionalLockfileNames, name) ||
		(strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt") && !strings.Contains(name, "/")) ||
		name == "node_modules/.package-lock.json" || name == "vendor/composer/installed.json"
}

// Discovery is what the command discover reads through. It may list
// directories below a few roots (the usual places of applications), look at
// any path without opening it, and open only:
//   - files with the name of a lockfile,
//   - the files of a few fixed directories whose names a filter accepts (the
//     configuration of web servers and of systemd units),
//   - single fixed files (the status file of the package database), and the entries of
//     its journal (named with digits).
//
// Names that are never opened stay refused. Every opened and listed path is
// recorded, as by the guard of the other commands.
type Discovery struct {
	inner FS

	mu     sync.Mutex
	trees  []string
	dirs   map[string]func(name string) bool
	files  map[string]bool
	opened []string
	listed []string
}

func NewDiscovery(inner FS) *Discovery {
	return &Discovery{inner: inner, dirs: map[string]func(string) bool{}, files: map[string]bool{}}
}

// AllowTree allows listing root and the directories below it. How deep the
// discovery goes is its own limit.
func (d *Discovery) AllowTree(root string) {
	if cleaned, err := clean(root); err == nil {
		d.mu.Lock()
		d.trees = append(d.trees, cleaned)
		d.mu.Unlock()
	}
}

// AllowConfigDir allows listing dir and opening the files directly in it whose
// name accept takes.
func (d *Discovery) AllowConfigDir(dir string, accept func(name string) bool) {
	if cleaned, err := clean(dir); err == nil {
		d.mu.Lock()
		d.dirs[cleaned] = accept
		d.mu.Unlock()
	}
}

// AllowFile allows opening one fixed file.
func (d *Discovery) AllowFile(path string) {
	if cleaned, err := clean(path); err == nil {
		d.mu.Lock()
		d.files[cleaned] = true
		d.mu.Unlock()
	}
}

func isLockfileName(name string) bool {
	return slices.Contains(LockfileNames, name)
}

func (d *Discovery) inTree(path string) bool {
	for _, root := range d.trees {
		if path == root || strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}

func (d *Discovery) Open(path string) (io.ReadCloser, error) {
	cleaned, err := clean(path)
	if err != nil {
		return nil, err
	}
	if DeniedName(cleaned, true) {
		return nil, fmt.Errorf("%w: files of this name are never opened", ErrDenied)
	}
	d.mu.Lock()
	accept, inDir := d.dirs[filepath.Dir(cleaned)]
	allowed := d.files[cleaned] || isLockfileName(filepath.Base(cleaned)) || (inDir && accept(filepath.Base(cleaned)))
	if allowed {
		d.opened = append(d.opened, cleaned)
	}
	d.mu.Unlock()
	if !allowed {
		return nil, fmt.Errorf("%w: not a file the discovery reads", ErrDenied)
	}
	return d.inner.Open(cleaned)
}

// Stat looks at a path without opening it.
func (d *Discovery) Stat(path string) (Info, error) {
	cleaned, err := clean(path)
	if err != nil {
		return Info{}, err
	}
	return d.inner.Stat(cleaned)
}

// Readlink returns the target of a link, as Stat says what a path is: nothing
// is opened. The discovery resolves every candidate with it.
func (d *Discovery) Readlink(path string) (string, error) {
	cleaned, err := clean(path)
	if err != nil {
		return "", err
	}
	linker, ok := d.inner.(Linker)
	if !ok {
		return "", fmt.Errorf("%w: links cannot be read", ErrDenied)
	}
	return linker.Readlink(cleaned)
}

func (d *Discovery) ReadDir(path string) ([]string, error) {
	cleaned, err := clean(path)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	_, isConfigDir := d.dirs[cleaned]
	allowed := isConfigDir || d.inTree(cleaned)
	if allowed {
		d.listed = append(d.listed, cleaned)
	}
	d.mu.Unlock()
	if !allowed {
		return nil, fmt.Errorf("%w: directory is not one the discovery lists", ErrDenied)
	}
	return d.inner.ReadDir(cleaned)
}

// Opened returns the paths that were opened, in order.
func (d *Discovery) Opened() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.opened...)
}

// Listed returns the directories that were listed, in order.
func (d *Discovery) Listed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.listed...)
}
