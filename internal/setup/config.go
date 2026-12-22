package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// Keep unknown fields, key spelling, whitespace and number lexemes intact.
// "-" means keep, "" means an explicitly empty selection.
func options(data []byte, collect, names string) ([]byte, bool, error) {
	if !json.Valid(data) || !slices.Contains([]string{"-", "true", "false"}, names) {
		return nil, false, invalid
	}
	var selected []string
	if collect != "-" {
		selected = []string{}
		if collect != "" {
			selected = strings.Split(collect, ",")
		}
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, false, invalid
	}
	var out bytes.Buffer
	seen := map[string]bool{}
	offset := int64(0)
	for d.More() {
		t, err := d.Token()
		var value json.RawMessage
		key, ok := t.(string)
		if err != nil || !ok || d.Decode(&value) != nil {
			return nil, false, invalid
		}
		key = strings.ReplaceAll(strings.ToLower(key), "ſ", "s")
		if key != "collect" && key != "no_names" {
			continue
		}
		if seen[key] || string(value) == "null" {
			return nil, false, invalid
		}
		seen[key] = true
		out.Write(data[offset : d.InputOffset()-int64(len(value))])
		offset = d.InputOffset()
		if key == "collect" {
			var old []string
			if json.Unmarshal(value, &old) != nil || !valid(old) {
				return nil, false, invalid
			}
			if collect == "-" {
				selected = old
			} else {
				value, _ = json.Marshal(selected)
			}
		} else {
			if string(value) != "true" && string(value) != "false" {
				return nil, false, invalid
			}
			if names != "-" {
				value = []byte(names)
			}
		}
		out.Write(value)
	}
	if !valid(selected) {
		return nil, false, invalid
	}
	end := bytes.LastIndexByte(data, '}')
	out.Write(data[offset:end])
	comma := len(bytes.TrimSpace(data[bytes.IndexByte(data, '{')+1:end])) > 0
	add := func(key string, value []byte) {
		if comma {
			out.WriteByte(',')
		}
		comma = true
		out.WriteString("\"" + key + "\":")
		out.Write(value)
	}
	if collect != "-" && !seen["collect"] {
		b, _ := json.Marshal(selected)
		add("collect", b)
	}
	if names != "-" && !seen["no_names"] {
		add("no_names", []byte(names))
	}
	out.Write(data[end:])
	return out.Bytes(), selected == nil || slices.Contains(selected, "containers"), nil
}

var invalid = errors.New("unsafe installation state")

func valid(selected []string) bool {
	for i, name := range selected {
		switch name {
		case "applications", "cms", "containers", "runtimes", "tools", "programs", "processes", "resources", "ports":
		default:
			return false
		}
		if slices.Contains(selected[:i], name) {
			return false
		}
	}
	return true
}
