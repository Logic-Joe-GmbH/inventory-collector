package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The ingest bundle imports the same manifest. Preserve the 0.4.2 list order.
//
//go:embed files.json
var manifest []byte

type layout struct {
	Programs []string
	Files    []string
	BOM      string
}

// Object keys give the TypeScript route a finite filename union. Iterate
// tokens rather than a map to retain the historical checksum order.
func (l *layout) include(data json.RawMessage) {
	d := json.NewDecoder(bytes.NewReader(data))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		panic("invalid delivery layout")
	}
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		var kind string
		if err != nil || !ok || d.Decode(&kind) != nil {
			panic("invalid manifest entry")
		}
		switch kind {
		case "binary":
			l.Programs = append(l.Programs, name)
		case "text":
			l.Files = append(l.Files, name)
		case "bom":
			l.BOM = name
		default:
			panic("unknown file kind")
		}
	}
}

var versionPattern = regexp.MustCompile(`^([0-9]{1,4})\.([0-9]{1,4})\.[0-9]{1,4}(-[0-9A-Za-z.]{1,32})?$`)

func modern(version string) bool {
	m := versionPattern.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major > 0 || minor >= 6
}

func delivery(version string) layout {
	var groups struct{ Legacy, Since060 json.RawMessage }
	if err := json.Unmarshal(manifest, &groups); err != nil {
		panic(err)
	}
	var l layout
	l.include(groups.Legacy)
	if modern(version) {
		l.include(groups.Since060)
	}
	return l
}

func (l layout) binaries() []string {
	return slices.Clone(l.Programs)
}

func (l layout) names() []string {
	return append(append(l.binaries(), l.BOM), l.Files...)
}

func regular(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 64<<20 {
		return nil, fmt.Errorf("missing or invalid release file %s", filepath.Base(path))
	}
	return os.ReadFile(path)
}

// No ambient glob of the build directory can add a binary or mask an omission.
func stage(version, dir string) error {
	if !versionPattern.MatchString(version) {
		return errors.New("invalid version")
	}
	l := delivery(version)
	for _, name := range l.Files {
		path := filepath.Join("deploy", "systemd", name)
		switch name {
		case "LICENSE", "NOTICE":
			path = name
		case "install.sh", "uninstall.sh":
			path = filepath.Join("deploy", "install", name)
		}
		data, err := regular(path)
		if err != nil {
			return err
		}
		if name == "install.sh" {
			data = bytes.ReplaceAll(data, []byte("@VERSION@"), []byte(version))
			data = bytes.ReplaceAll(data, []byte("@FILES@"), []byte(strings.Join(l.names(), " ")))
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	for _, name := range l.binaries() {
		fmt.Println(name)
	}
	return nil
}

// Validate even when a truncated list in the record and on disk agree.
func verifyDelivery(version, dir string, sums []byte) error {
	if !versionPattern.MatchString(version) {
		return errors.New("invalid version")
	}
	if !modern(version) {
		return nil
	}
	var expected bytes.Buffer
	names := delivery(version).names()
	for _, name := range names {
		data, err := regular(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		fmt.Fprintf(&expected, "%x  %s\n", sha256.Sum256(data), name)
	}
	if !bytes.Equal(expected.Bytes(), sums) {
		return errors.New("incomplete or inconsistent release manifest")
	}
	v, err := regular(filepath.Join(dir, "VERSION"))
	if err != nil || string(v) != version+"\n" {
		return errors.New("wrong delivery version")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "VERSION", "SHA256SUMS", signatureFile, signersFile:
		default:
			if !slices.Contains(names, entry.Name()) {
				return errors.New("unexpected release file")
			}
		}
	}
	return nil
}
