package sqlite

import (
	"encoding/binary"
	"math"
)

type tree struct {
	*database
	catalog   bool
	leafDepth int
}

func (d *database) walk(id uint32, catalog bool) error {
	t := tree{database: d, catalog: catalog}
	return t.visit(id, 1, 0, math.MaxInt64)
}

// Table keys in both sqlite_schema and the autoincrement Packages table
// are positive. Each child owns (lower, upper]. Separators may outlive
// deleted keys, so equality with the last key is not required.
func (t *tree) visit(id uint32, depth int, lower, upper uint64) error {
	if depth > maxDepth {
		return ErrDepth
	}
	p := make([]byte, t.pageSize)
	if err := t.page(id, p); err != nil {
		return err
	}
	start := 0
	if id == 1 {
		if [100]byte(p) != t.header {
			return ErrChanged
		}
		start = 100
	}
	h := p[start:]
	leaf := h[0] == 13
	pointers := start + 8
	if leaf {
		if t.leafDepth != 0 && t.leafDepth != depth {
			return ErrInvalid
		}
		t.leafDepth = depth
	} else if h[0] == 5 {
		pointers += 4
	} else {
		return ErrInvalid
	}
	count := int(binary.BigEndian.Uint16(h[3:]))
	first := int(binary.BigEndian.Uint16(h[5:]))
	if first == 0 {
		first = 65536
	}
	if first > len(p) || pointers+2*count > first || h[7] > 60 {
		return ErrInvalid
	}
	if count == 0 && (!leaf || depth != 1 || first != len(p)) {
		return ErrInvalid
	}

	// Track occupied bytes to reject overlapping cells, including aliases
	// with free blocks. The sum of successful marks is at most one page.
	used := make([]bool, len(p))
	for off := int(binary.BigEndian.Uint16(h[1:])); off != 0; {
		if err := t.step(); err != nil {
			return err
		}
		if off < first || off+4 > len(p) {
			return ErrInvalid
		}
		next := int(binary.BigEndian.Uint16(p[off:]))
		n := int(binary.BigEndian.Uint16(p[off+2:]))
		if n < 4 || (next != 0 && next < off+n) || !mark(used, off, n) {
			return ErrInvalid
		}
		off = next
	}
	for i := range count {
		if err := t.step(); err != nil {
			return err
		}
		off := int(binary.BigEndian.Uint16(p[pointers+2*i:]))
		if off < first || off+4 > len(p) || used[off] {
			return ErrInvalid
		}
		cell := p[off:]
		size, prefix := uint64(0), 4
		if leaf {
			size, prefix = varint(cell)
			if prefix == 0 || size == 0 {
				return ErrInvalid
			}
		}
		key, n := varint(cell[prefix:])
		if n == 0 || key <= lower || key > upper {
			return ErrInvalid
		}
		if leaf {
			if err := t.row(cell, size, prefix+n, used, off); err != nil {
				return err
			}
		} else {
			if key == upper || !mark(used, off, prefix+n) {
				return ErrInvalid
			}
			if err := t.visit(binary.BigEndian.Uint32(cell), depth+1, lower, key); err != nil {
				return err
			}
		}
		lower = key
	}
	fragments, gap := 0, 0
	for _, taken := range used[first:] {
		if taken {
			gap = 0
			continue
		}
		gap++
		fragments++
		if gap > 3 {
			return ErrInvalid
		}
	}
	if fragments != int(h[7]) {
		return ErrInvalid
	}
	if !leaf {
		return t.visit(binary.BigEndian.Uint32(h[8:]), depth+1, lower, upper)
	}
	return nil
}

func mark(used []bool, off, n int) bool {
	if off+n > len(used) {
		return false
	}
	for i := off; i < off+n; i++ {
		if used[i] {
			return false
		}
		used[i] = true
	}
	return true
}

// SQLite table leaf payload split (file format 1.6). The caller bounds
// size before converting the untrusted length to int.
func localBytes(size, page int) int {
	if size <= page-35 {
		return size
	}
	minimum := (page-12)*32/255 - 23
	k := minimum + (size-minimum)%(page-4)
	if k <= page-35 {
		return k
	}
	return minimum
}

func (t *tree) row(cell []byte, size uint64, prefix int, used []bool, off int) error {
	if t.catalog {
		if t.schema >= maxSchemaRows || size > maxSchemaSize {
			return ErrSchema
		}
		t.schema++
	} else {
		if t.limits.Records <= 0 {
			return ErrRecords
		}
		t.limits.Records--
		// Header length, NULL and up to four bytes for the blob serial type.
		if size > MaxBlobSize+6 {
			return ErrRecordSize
		}
	}
	if size > uint64(t.size) {
		return ErrInvalid
	}
	total := int(size)
	local := localBytes(total, t.pageSize)
	end := prefix + local
	span := end
	if local < total {
		span += 4
	}
	if !mark(used, off, max(span, 4)) {
		return ErrInvalid
	}
	data := cell[prefix:end:end]
	if local < total {
		var err error
		data, err = t.extend(data, total, binary.BigEndian.Uint32(cell[end:]))
		if err != nil {
			return err
		}
	}
	if t.catalog {
		return t.table(data)
	}
	blob, err := packageBlob(data)
	if err != nil {
		return err
	}
	if !t.yield(blob) {
		return ErrStopped
	}
	return nil
}

func (d *database) extend(local []byte, total int, id uint32) ([]byte, error) {
	pages := (total - len(local) + d.pageSize - 5) / (d.pageSize - 4)
	if pages >= len(d.used)-1 || id == 0 || id >= uint32(len(d.used)) {
		return nil, ErrInvalid
	}
	if int64(pages)*int64(d.pageSize) > d.limits.Bytes {
		return nil, ErrBytes
	}
	if pages > d.limits.Steps {
		return nil, ErrSteps
	}
	if cap(d.overflow) < total {
		d.overflow = make([]byte, total)
	}
	data := d.overflow[:total:total]
	for pos := copy(data, local); pos < total; {
		if err := d.page(id, d.scratch); err != nil {
			return nil, err
		}
		id = binary.BigEndian.Uint32(d.scratch)
		pos += copy(data[pos:], d.scratch[4:])
	}
	if id != 0 {
		return nil, ErrInvalid
	}
	return data, nil
}
