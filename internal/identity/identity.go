// Package identity derives host-local keys and limits what readers may disclose
// about installations and packages. It never opens a file or resolves links.
package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Keep the domains distinct until serialization, even though all digests
// have the same wire format.
type SlotKey string
type InstanceKey string
type ImageKey string
type LocalKey string
type PackageKey string

// Host denotes the host root. For a container, pass its verified slot key.
const Host SlotKey = "host"

type Options struct {
	NoNames           bool
	DiscoveryNoLabels bool
	// Homes contains account home directories from discovery, within the root.
	// Without this list the fixed exclusions still apply.
	Homes []string
}

type Policy struct {
	salt  *[32]byte
	opts  Options
	homes *homeNode
}

// Lookup scales with the path length, independent of the number of accounts.
// Keep paths behind a pointer so formatting a Policy does not print the list.
type homeNode struct {
	home     bool
	children map[string]*homeNode
}

var (
	errSalt    = errors.New("invalid discovery salt")
	errInvalid = errors.New("invalid identity input")
	keyPattern = regexp.MustCompile("^[0-9a-f]{64}$")
	familyID   = regexp.MustCompile("^[a-z][a-z0-9_-]{0,62}$")
)

// New takes a copy of the persistent salt already verified by discovery.
// Never substitute a transient salt on failure.
func New(salt []byte, opts Options) (*Policy, error) {
	if len(salt) != 32 || [32]byte(salt) == [32]byte{} {
		return nil, errSalt
	}
	homes := &homeNode{}
	for _, home := range opts.Homes {
		clean, ok := normalize(home, true)
		if !ok {
			return nil, errInvalid
		}
		node := homes
		for part := range strings.SplitSeq(clean, "/") {
			if part == "" {
				continue
			}
			if node.children == nil {
				node.children = make(map[string]*homeNode)
			}
			if node.children[part] == nil {
				node.children[part] = &homeNode{}
			}
			node = node.children[part]
		}
		node.home = true
	}
	opts.Homes = nil
	key := [32]byte(salt)
	return &Policy{salt: &key, opts: opts, homes: homes}, nil
}

// Each field, including the domain, is prefixed by its byte count (uint32 BE).
func (p *Policy) derive(domain string, fields ...string) (string, error) {
	if p == nil || p.salt == nil {
		return "", errSalt
	}
	mac := hmac.New(sha256.New, p.salt[:])
	write := func(s string) {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(s)))
		mac.Write(size[:])
		mac.Write([]byte(s))
	}
	write(domain)
	for _, field := range fields {
		write(field)
	}
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// KeyID identifies the source of the host-local keys across inventories.
// An uninitialized policy has no source and returns the empty string.
func (p *Policy) KeyID() string {
	id, err := p.derive("key-source-v1", "")
	if err != nil {
		return ""
	}
	return id
}

func validText(s string, max int) bool {
	if len(s) == 0 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// Require the resolved path inside the reader's root. Reject parent hops
// before cleaning: lexical normalization cannot resolve symlinks safely.
func normalize(s string, absolute bool) (string, bool) {
	if !validText(s, 4096) || path.IsAbs(s) != absolute || strings.Contains(s, "\\") {
		return "", false
	}
	for part := range strings.SplitSeq(s, "/") {
		if part == ".." || len(part) > 255 {
			return "", false
		}
	}
	clean := path.Clean(s)
	return clean, clean != "."
}

// Instance uses the installation directory (per tool), executable or outer
// archive, followed by relative archive entries, outermost first. Family is a
// reader constant. Versions, display names and placement classes have no input.
func (p *Policy) Instance(family string, slot SlotKey, location string, entries ...string) (InstanceKey, error) {
	if !familyID.MatchString(family) || !validSlot(slot) || len(entries) > 3 {
		return "", errInvalid
	}
	root, ok := normalize(location, true)
	if !ok {
		return "", errInvalid
	}
	fields := []string{family, string(slot), root}
	for _, entry := range entries {
		item, ok := normalize(entry, false)
		if !ok {
			return "", errInvalid
		}
		fields = append(fields, item)
	}
	key, err := p.derive("instance-v1", fields...)
	return InstanceKey(key), err
}

func validSlot(slot SlotKey) bool {
	return slot == Host || validKey(string(slot))
}

func validKey(key string) bool {
	return keyPattern.MatchString(key) && strings.Trim(key, "0") != ""
}

// Slot hashes the ordered fields of an already verified container placement.
// The container reader owns the source-specific checks and normalization.
func (p *Policy) Slot(source string, fields ...string) (SlotKey, error) {
	if !familyID.MatchString(source) || len(fields) < 2 || len(fields) > 4 {
		return "", errInvalid
	}
	for _, field := range fields {
		if !validText(field, 64) {
			return "", errInvalid
		}
	}
	key, err := p.derive("container-slot-v1", append([]string{source}, fields...)...)
	return SlotKey(key), err
}

// ImageKey accepts only a complete ImageID, including the algorithm.
func (p *Policy) ImageKey(id string) (ImageKey, error) {
	digest, ok := strings.CutPrefix(id, "sha256:")
	if !ok || !validKey(digest) {
		return "", errInvalid
	}
	key, err := p.derive("container-image-v1", id)
	return ImageKey(key), err
}
