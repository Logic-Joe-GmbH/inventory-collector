package gobin

import (
	"bytes"
	"debug/buildinfo"
	"encoding/binary"
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	maxProgram = 512 << 20
	maxReads   = 4 << 20
	maxModules = 10000
)

var goRelease = regexp.MustCompile("^go([0-9]{1,3}[.][0-9]{1,3}([.][0-9]{1,4})?((rc|beta)[0-9]{1,3})?)$")

// Limit both cumulative and individual reads, including ELF metadata and
// build strings. Never turn a parser's short read into evidence of absence.
type bounded struct {
	file   contract.File
	meter  contract.Meter
	left   int64
	failed bool
	magic  bool
}

func (b *bounded) ReadAt(p []byte, off int64) (int, error) {
	n := int64(len(p))
	if off < 0 || off > b.file.Info().Size || n > b.left || n > 1<<20 || !b.meter.Active() {
		b.failed = true
		return 0, contract.ErrTooLarge
	}
	b.left -= n
	got, err := b.file.ReadAt(p, off)
	b.magic = b.magic || bytes.Contains(p[:got], []byte("\xff Go buildinf:")) || bytes.Contains(p[:got], []byte(".go.buildinfo"))
	if bytes.Count(p[:got], []byte{'\n'}) > maxModules+512 {
		b.failed = true
		return 0, contract.ErrTooLarge
	}
	return got, err
}

// Parse is also called for personal tools and resolved service executables.
// The caller owns the guarded file, the program identity and final close.
func Parse(in contract.Input, file contract.File, instance identity.InstanceKey, place string) contract.Result {
	switch place {
	case "system", "person", "opt", "local", "tmp", "container":
	default:
		return contract.Result{Status: "invalid"}
	}
	gap := contract.Result{Status: "truncated", Skipped: 1}
	bad := contract.Result{Status: "unsupported", Skipped: 1}
	absent := contract.Result{Status: "absent"}
	size := file.Info().Size
	if size > maxProgram || size < 0 {
		return gap
	}
	if size == 0 {
		return absent
	}
	b := bounded{file: file, meter: in.Budget, left: maxReads}
	var header [64]byte
	n, err := b.ReadAt(header[:min(size, 64)], 0)
	if err != nil {
		return contract.Result{Status: "unreadable", Skipped: 1}
	}
	if n < 4 || string(header[:4]) != "\x7fELF" {
		return absent
	}
	if n < 52 || header[6] != 1 || (header[5] != 1 && header[5] != 2) {
		return bad
	}
	var order binary.ByteOrder = binary.LittleEndian
	if header[5] == 2 {
		order = binary.BigEndian
	}
	// Bound table allocations before the standard library reads the ELF.
	offset := 42
	switch header[4] {
	case 1:
	case 2:
		if n < 64 {
			return bad
		}
		offset = 54
	default:
		return bad
	}
	ph, sh := order.Uint16(header[offset+2:]), order.Uint16(header[offset+6:])
	if ph > 512 || sh > 4096 || order.Uint16(header[offset:]) > 64 || order.Uint16(header[offset+4:]) > 64 {
		return gap
	}
	if ph == 0 || sh == 0 {
		return bad
	}
	if !in.Budget.Reserve(32 << 20) {
		return gap
	}
	defer in.Budget.Release(32 << 20)
	info, err := buildinfo.Read(&b)
	if b.failed {
		return gap
	}
	if err != nil {
		// debug/buildinfo exposes no exported sentinel for non-Go ELF.
		// Only its exact negative result is an absence, never parser errors.
		if !b.magic && err.Error() == "not a Go executable" {
			return absent
		}
		return bad
	}
	return components(in, info, instance, place)
}

func components(in contract.Input, info *buildinfo.BuildInfo, instance identity.InstanceKey, place string) contract.Result {
	got := contract.Result{Status: "read"}
	seen := map[string]bool{}
	emit := func(id, name, ver, purl string) {
		if seen[id] || !in.Budget.Reserve(2048) {
			got.Status = "truncated"
			got.Skipped++
			return
		}
		seen[id] = true
		got.Components = append(got.Components, contract.Component{
			Type: "library", Name: name, Version: ver, Purl: purl,
			BOMRef: "go_binaries/" + string(instance) + "/" + id,
			Properties: []contract.Property{
				{Name: "secmon:instance-key", Value: string(instance)},
				{Name: "secmon:install-place", Value: place},
			},
		})
	}
	if v := goRelease.FindStringSubmatch(info.GoVersion); v != nil {
		emit("stdlib", "stdlib", v[1], "pkg:golang/stdlib@"+v[1])
	} else {
		got.Status, got.Skipped = "partial", 1
	}
	// Vendored builds omit sums. The exact module list and canonical
	// version are checked by GoModule regardless of the build mode.
	module := func(name, version string, replaced bool) {
		if replaced || version == "(devel)" {
			// A replacement or local build has no public evidence. Hash
			// only the original name, never a replacement or build setting.
			key, err := in.Names.Instance("go_private", in.Slot, "/"+string(instance), name)
			if err != nil {
				got.Status, got.Skipped = "partial", got.Skipped+1
				return
			}
			emit(string(key), "private", "", "")
			return
		}
		pkg, err := in.Names.GoModule(instance, name, version)
		if err != nil {
			got.Status, got.Skipped = "partial", got.Skipped+1
			return
		}
		if pkg.PublicName == "" || pkg.Version == "" {
			emit(string(pkg.Key), "private", "", "")
			return
		}
		v := strings.ReplaceAll(pkg.Version, "+", "%2B")
		emit(string(pkg.Key), pkg.PublicName, pkg.Version, "pkg:golang/"+pkg.PublicName+"@"+v)
	}
	if info.Main.Path != "" {
		module(info.Main.Path, info.Main.Version, info.Main.Replace != nil)
	}
	for i, dep := range info.Deps {
		if i >= maxModules || !in.Budget.Active() {
			got.Status, got.Skipped = "truncated", got.Skipped+len(info.Deps)-i
			break
		}
		if dep == nil {
			got.Status, got.Skipped = "partial", got.Skipped+1
			continue
		}
		module(dep.Path, dep.Version, dep.Replace != nil)
	}
	return got
}
