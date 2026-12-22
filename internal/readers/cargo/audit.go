package cargo

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Parse takes only the file already opened by the program reader. Read the
// ELF section table, its string table and .dep-v0. No section decompression
// by an ELF loader and no allocation based on unchecked section lengths.
func Parse(in contract.Input, file contract.File, instance identity.InstanceKey, place string) contract.Result {
	bad := contract.Result{Status: "unsupported", Skipped: 1}
	gap := contract.Result{Status: "truncated", Skipped: 1}
	absent := contract.Result{Status: "absent"}
	size := file.Info().Size
	switch place {
	case "system", "person", "opt", "local", "tmp", "container":
	default:
		return contract.Result{Status: "invalid"}
	}
	if size < 0 || size > 512<<20 || !in.Budget.Reserve(56<<20) {
		return gap
	}
	defer in.Budget.Release(56 << 20)
	if size < 4 {
		return absent
	}
	var h [64]byte
	if _, err := file.ReadAt(h[:min(size, 64)], 0); err != nil {
		return contract.Result{Status: "unreadable", Skipped: 1}
	}
	if string(h[:4]) != "\x7fELF" {
		return absent
	}
	if h[6] != 1 || (h[5] != 1 && h[5] != 2) {
		return bad
	}
	var order binary.ByteOrder = binary.LittleEndian
	if h[5] == 2 {
		order = binary.BigEndian
	}
	word, offset, width := 4, 32, 40
	switch h[4] {
	case 1:
		if size < 52 {
			return bad
		}
	case 2:
		if size < 64 {
			return bad
		}
		word, offset, width = 8, 40, 64
	default:
		return bad
	}
	value := func(data []byte) int64 {
		if word == 4 {
			return int64(order.Uint32(data))
		}
		return int64(order.Uint64(data))
	}
	start := value(h[offset:])
	n := int(order.Uint16(h[offset+word+12:]))
	index := int(order.Uint16(h[offset+word+14:]))
	if start == 0 && n == 0 && index == 0 {
		return absent
	}
	if n > 4096 {
		return gap
	}
	if index <= 0 || index >= n || int(order.Uint16(h[offset+word+10:])) != width ||
		start < 0 || start > size-int64(n*width) {
		return bad
	}
	table := make([]byte, n*width)
	if _, err := file.ReadAt(table, start); err != nil {
		return bad
	}
	section := func(i int, want uint32, maximum int64) ([]byte, bool) {
		entry := table[i*width:]
		pos, length := value(entry[8+2*word:]), value(entry[8+3*word:])
		if length > maximum {
			return nil, true
		}
		if pos < 0 || length < 1 || pos > size-length || order.Uint32(entry[4:]) != want || value(entry[8:])&0x800 != 0 {
			return nil, false
		}
		data := make([]byte, length)
		if _, err := file.ReadAt(data, pos); err != nil {
			return nil, false
		}
		return data, false
	}
	names, large := section(index, 3, 1<<20)
	if large {
		return gap
	}
	if len(names) == 0 || names[0] != 0 || names[len(names)-1] != 0 {
		return bad
	}
	found := -1
	for i := 1; i < n; i++ {
		if !in.Budget.Active() {
			return gap
		}
		at := int(order.Uint32(table[i*width:]))
		if at < 0 || at >= len(names) {
			return bad
		}
		if bytes.HasPrefix(names[at:], []byte(".dep-v0\x00")) {
			if found != -1 {
				return bad
			}
			found = i
		} else if bytes.HasPrefix(names[at:], []byte(".dep-v")) {
			return bad
		}
	}
	if found < 0 {
		return absent
	}
	data, large := section(found, 1, 2<<20)
	if large {
		return gap
	}
	raw := bytes.NewReader(data)
	r, err := zlib.NewReader(raw)
	if err != nil {
		return bad
	}
	out := make([]byte, min(maxJSON, 100*len(data))+1)
	got, err := io.ReadFull(r, out)
	closeErr := r.Close()
	if got == len(out) {
		return gap
	}
	if err != io.ErrUnexpectedEOF || closeErr != nil || raw.Len() != 0 {
		return bad
	}
	return decode(in, out[:got], instance, place, true)
}
