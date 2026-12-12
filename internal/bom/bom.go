// Package bom holds the CycloneDX 1.6 document the collector sends and its
// one serialization. The document carries no time and no random identifier, so
// that an unchanged host yields the same bytes and the same checksum.
package bom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	SpecVersion = "1.6"
	// MaxText is the longest name or version the importer of the platform accepts.
	MaxText = 1024
	// MaxPurl is the longest package URL the importer accepts.
	MaxPurl = 2048
)

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type Component struct {
	Type       string      `json:"type"`
	BOMRef     string      `json:"bom-ref"`
	Group      string      `json:"group,omitempty"`
	Name       string      `json:"name"`
	Version    string      `json:"version,omitempty"`
	Scope      string      `json:"scope,omitempty"`
	Hashes     []Hash      `json:"hashes,omitempty"`
	Purl       string      `json:"purl,omitempty"`
	CPE        string      `json:"cpe,omitempty"`
	Properties []Property  `json:"properties,omitempty"`
	Components []Component `json:"components,omitempty"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type Lifecycle struct {
	Phase string `json:"phase"`
}

type Metadata struct {
	Lifecycles []Lifecycle `json:"lifecycles"`
	Properties []Property  `json:"properties,omitempty"`
}

type Document struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

// New returns an empty document of the lifecycle phase "operations".
func New() *Document {
	return &Document{
		BOMFormat:   "CycloneDX",
		SpecVersion: SpecVersion,
		Version:     1,
		Metadata:    Metadata{Lifecycles: []Lifecycle{{Phase: "operations"}}},
		Components:  []Component{},
	}
}

// Text makes a string safe to send: valid UTF-8 without control characters and
// without the two separators JSON serializers treat differently. With that,
// the bytes the collector sends equal JSON.stringify of the parsed document.
func Text(value string) string {
	if !utf8.ValidString(value) {
		value = strings.ToValidUTF8(value, "")
	}
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' || r == utf8.RuneError {
			return -1
		}
		return r
	}, value)
	return strings.TrimSpace(clean)
}

// Usable reports whether a text fits the limits of the importer.
func Usable(value string, limit int) bool {
	return value != "" && len(value) <= limit && Text(value) == value
}

// SortComponents orders components and everything below them by reference.
func SortComponents(components []Component) {
	sort.SliceStable(components, func(i, j int) bool { return components[i].BOMRef < components[j].BOMRef })
	for i := range components {
		SortComponents(components[i].Components)
		sort.SliceStable(components[i].Properties, func(a, b int) bool {
			return components[i].Properties[a].Name < components[i].Properties[b].Name
		})
	}
}

// Encode is the one serialization: compact, members in the order of the
// structs, no escaping beyond what JSON requires.
func Encode(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buffer.Bytes(), "\n"), nil
}

// Checksum is the SHA-256 of the serialized document, in lower-case hexadecimal.
func Checksum(encoded []byte) string {
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// Count returns the number of components including nested ones.
func Count(components []Component) int {
	total := len(components)
	for _, component := range components {
		total += Count(component.Components)
	}
	return total
}
