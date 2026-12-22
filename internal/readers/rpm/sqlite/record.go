package sqlite

import (
	"bytes"
	"regexp"
)

// SQLite uses big-endian groups of seven bits and an eight-bit ninth
// byte. A zero width denotes a truncated encoding.
func varint(p []byte) (uint64, int) {
	var v uint64
	for i, b := range p {
		if i == 8 {
			return v<<8 | uint64(b), 9
		}
		v = v<<7 | uint64(b&127)
		if b < 128 {
			return v, i + 1
		}
	}
	return 0, 0
}

type field struct {
	kind uint64
	data []byte
}

// Split a record only if the expected columns consume the entire header
// and body. Never convert a serial length to int before checking its range.
func decode(data []byte, fields []field) bool {
	end, n := varint(data)
	if n == 0 || end < uint64(n) || end > uint64(len(data)) {
		return false
	}
	header, body := data[n:end], data[end:]
	for i := range fields {
		kind, width := varint(header)
		if width == 0 || kind == 10 || kind == 11 {
			return false
		}
		header = header[width:]
		var length uint64
		if kind < 10 {
			length = [...]uint64{0, 1, 2, 3, 4, 6, 8, 8, 0, 0}[kind]
		} else {
			length = (kind - 12) / 2
		}
		if length > uint64(len(body)) {
			return false
		}
		fields[i] = field{kind, body[:length:length]}
		body = body[length:]
	}
	return len(header) == 0 && len(body) == 0
}

func packageBlob(data []byte) ([]byte, error) {
	var cols [2]field
	if !decode(data, cols[:]) || cols[0].kind != 0 ||
		cols[1].kind < 12 || cols[1].kind%2 != 0 {
		return nil, ErrInvalid
	}
	if len(cols[1].data) > MaxBlobSize {
		return nil, ErrRecordSize
	}
	return cols[1].data, nil
}

func (f field) text() bool {
	return f.kind >= 13 && f.kind%2 == 1
}

func (f field) pageNumber() (uint32, bool) {
	switch f.kind {
	case 0, 8:
		return 0, true
	case 1, 2, 3, 4:
		if f.data[0]&128 == 0 {
			var v uint32
			for _, b := range f.data {
				v = v<<8 | uint32(b)
			}
			return v, true
		}
	}
	return 0, false
}

// Match just the measured declaration, never interpret SQL. Checking it
// also rules out an unrelated empty table that happens to have this name.
var declaration = regexp.MustCompile(`(?i)^CREATE\s+TABLE\s+('Packages'|"Packages"|Packages)\s*\(\s*hnum\s+INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\s*,\s*blob\s+BLOB\s+NOT\s+NULL\s*\)$`)

func (d *database) table(data []byte) error {
	var cols [5]field
	if !decode(data, cols[:]) || !cols[0].text() || !cols[1].text() ||
		!cols[2].text() || (!cols[4].text() && cols[4].kind != 0) {
		return ErrInvalid
	}
	root, ok := cols[3].pageNumber()
	if !ok || (root != 0 && d.claim(root) != nil) {
		return ErrInvalid
	}
	if !bytes.EqualFold(cols[1].data, []byte("Packages")) {
		return nil
	}
	if d.root != 0 || root == 0 || string(cols[0].data) != "table" ||
		string(cols[1].data) != "Packages" || string(cols[2].data) != "Packages" ||
		!declaration.Match(cols[4].data) {
		return ErrUnsupported
	}
	d.root = root
	return nil
}
