package cargo

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	maxJSON    = 8 << 20
	maxRecords = 10000
	registry   = "registry+https://github.com/rust-lang/crates.io-index"
)

var (
	crateName    = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_-]{0,63}$")
	crateVersion = regexp.MustCompile("^[0-9]{1,10}[.][0-9]{1,10}[.][0-9]{1,10}(-[A-Za-z0-9-]+([.][A-Za-z0-9-]+)*)?([+][A-Za-z0-9-]+([.][A-Za-z0-9-]+)*)?$")
)

// Check nesting, counts and duplicate keys before decoding into maps. Keys
// differing only in case must never merge via struct field matching.
func check(dec *json.Decoder, depth int, left *int, meter contract.Meter) error {
	if depth > 32 || *left <= 0 || !meter.Active() {
		return contract.ErrTooLarge
	}
	*left--
	token, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		if d == '{' {
			item, err := dec.Token()
			key, ok := item.(string)
			if err != nil || !ok || len(key) > 2048 || seen[key] {
				return contract.ErrUnreadable
			}
			seen[key] = true
		}
		if err := check(dec, depth+1, left, meter); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func read(in contract.Input) contract.Result {
	out := contract.Result{Status: "read"}
	for _, home := range in.Homes {
		if !in.Budget.Active() {
			return contract.Result{Status: "truncated", Skipped: 1}
		}
		var result contract.Result
		limits := contract.Limits{Read: maxJSON + 1, Memory: 48 << 20}
		err := in.Files.WithFile(home+"/.cargo/.crates2.json", limits, func(file contract.File) error {
			data, err := contract.ReadAll(file, maxJSON)
			if err != nil {
				return err
			}
			key, err := in.Names.Instance("tools", in.Slot, home+"/.cargo/bin")
			if err != nil {
				return contract.ErrUnreadable
			}
			result = decode(in, data, key, "person", false)
			return nil
		})
		switch {
		case errors.Is(err, contract.ErrNotExist), errors.Is(err, contract.ErrMasked):
			continue
		case errors.Is(err, contract.ErrTooLarge), errors.Is(err, contract.ErrBudget):
			result = contract.Result{Status: "truncated", Skipped: 1}
		case err != nil:
			result = contract.Result{Status: "unreadable", Skipped: 1}
		}
		if result.Status != "read" && out.Status != "truncated" {
			if out.Status == "read" || result.Status == "truncated" {
				out.Status = result.Status
			} else if out.Status != result.Status {
				out.Status = "partial"
			}
		}
		out.Skipped += result.Skipped
		out.Components = append(out.Components, result.Components...)
	}
	if len(out.Components) > 0 && (out.Status == "unsupported" || out.Status == "unreadable") {
		out.Status = "partial"
	}
	return out
}

func decode(in contract.Input, data []byte, key identity.InstanceKey, place string, audit bool) contract.Result {
	bad := contract.Result{Status: "unsupported", Skipped: 1}
	gap := contract.Result{Status: "truncated", Skipped: 1}
	if len(data) > maxJSON {
		return gap
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	left := 100000
	if err := check(dec, 1, &left, in.Budget); err != nil {
		if errors.Is(err, contract.ErrTooLarge) {
			return gap
		}
		return bad
	}
	if _, err := dec.Token(); err != io.EOF || !utf8.Valid(data) {
		return bad
	}
	var root map[string]json.RawMessage
	if json.Unmarshal(data, &root) != nil {
		return bad
	}
	var records []identity.Evidence
	if audit {
		var items []map[string]json.RawMessage
		switch string(root["format"]) {
		case "", "0", "1", "2", "8":
		default:
			return bad
		}
		if json.Unmarshal(root["packages"], &items) != nil || len(items) == 0 {
			return bad
		}
		if len(items) > maxRecords {
			return gap
		}
		for _, item := range items {
			var rec identity.Evidence
			if json.Unmarshal(item["name"], &rec.Name) != nil || json.Unmarshal(item["version"], &rec.Version) != nil ||
				json.Unmarshal(item["source"], &rec.Source) != nil {
				return bad
			}
			// cargo-auditable explicitly identifies crates.io. The generic
			// "registry" source is ambiguous and remains private.
			if rec.Source == "crates.io" {
				rec.Source = registry
			} else {
				rec.Source = ""
			}
			records = append(records, rec)
		}
	} else {
		var installs map[string]json.RawMessage
		if len(root) != 1 || json.Unmarshal(root["installs"], &installs) != nil || installs == nil {
			return bad
		}
		if len(installs) > maxRecords {
			return gap
		}
		for k, item := range installs {
			name, rest, first := strings.Cut(k, " ")
			version, source, second := strings.Cut(rest, " ")
			if !first || !second || len(source) < 3 || source[0] != '(' || source[len(source)-1] != ')' ||
				len(item) == 0 || item[0] != '{' {
				return bad
			}
			records = append(records, identity.Evidence{Name: name, Version: version, Source: source[1 : len(source)-1]})
		}
	}
	result := contract.Result{Status: "read"}
	groups := map[string][]identity.Evidence{}
	var keys []string
	for _, r := range records {
		if !crateName.MatchString(r.Name) || len(r.Version) > 128 || !crateVersion.MatchString(r.Version) {
			return bad
		}
		id := r.Name + "@" + r.Version
		if groups[id] == nil {
			keys = append(keys, id)
		}
		groups[id] = append(groups[id], r)
	}
	slices.Sort(keys)
	seen := map[string]bool{}
	for _, id := range keys {
		if !in.Budget.Active() || !in.Budget.Reserve(2048) {
			return gap
		}
		group := groups[id]
		pkg, err := in.Names.Tool("cargo", group[0].Name, group[0].Version, group...)
		if err != nil {
			return bad
		}
		c := contract.Component{Type: "library", Name: "private"}
		// Registry evidence binds the source. In no_names mode the shared
		// projection also requires a listed name and checks the whole version.
		if pkg.PublicName != "" {
			listed := identity.PublicPackage("cargo", pkg.PublicName)
			c = in.ApplicationPackage(c, "cargo", pkg.PublicName, pkg.Version, listed, false)
			// A public Cargo coordinate requires a version.
			if c.Version == "" {
				c.Name, c.Purl = "private", ""
			}
		}
		ref := "tools:cargo/" + string(key) + "/" + string(pkg.Key)
		if audit {
			ref = "programs/" + string(key) + "/cargo/" + string(pkg.Key)
		}
		if c.Version != "" {
			ref += "@" + c.Version
		}
		// The sender's component tree allows 64 bytes. A longer input can
		// still yield a valid private component with no version to send.
		if len(c.Version) > 64 || seen[ref] {
			result.Status, result.Skipped = "partial", result.Skipped+1
			continue
		}
		seen[ref] = true
		c.BOMRef = ref
		c.Properties = []contract.Property{
			{Name: "secmon:instance-key", Value: string(key)},
			{Name: "secmon:install-place", Value: place},
		}
		result.Components = append(result.Components, c)
	}
	return result
}
