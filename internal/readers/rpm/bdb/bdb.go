// Package bdb reads the little-endian Hash v9 Packages database used by
// RPM on UBI 8. Layout references: Berkeley DB dbinc/db_page.h (DBMETA,
// HMETA, PAGE, HKEYDATA, HOFFPAGE) and dbinc/hash.h (bucket numbering).
// No environment files, indices, recovery or Berkeley DB library.
package bdb

import (
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
)

const (
	MaxFileSize = 512 << 20
	MaxRecord   = 16 << 20
	MaxRecords  = 100_000
	pageHeader  = 26
)

var (
	ErrUnsupported = errors.New("bdb: unsupported format")
	ErrInvalid     = errors.New("bdb: invalid structure")
	ErrShort       = errors.New("bdb: incomplete database")
	ErrRead        = errors.New("bdb: read failed")
	ErrChanged     = errors.New("bdb: changed")
	ErrFileSize    = errors.New("bdb: file size limit")
	ErrRecordSize  = errors.New("bdb: record size limit")
	ErrRecords     = errors.New("bdb: record limit")
	ErrBudget      = errors.New("bdb: budget exhausted")
	ErrStopped     = errors.New("bdb: callback stopped")
)

type database struct {
	file     io.ReaderAt
	pageSize uint32
	seen     []bool
	keys     map[uint32]bool
	page     []byte
	scratch  []byte
	blob     []byte
	active   func() bool
	yield    func([]byte) bool
}

// Read visits each page at most once, apart from the two metadata checks.
// The caller meters reads, reserves memory, and checks file identity before
// and after the visit. Values are borrowed until yield returns. Discard all
// provisional results on any failure, including a failed close.
func Read(file io.ReaderAt, size int64, active func() bool, yield func([]byte) bool) error {
	if size > MaxFileSize {
		return ErrFileSize
	}
	if size < 512 {
		return ErrShort
	}
	if file == nil || active == nil || yield == nil {
		return ErrInvalid
	}
	d := database{file: file, active: active, yield: yield}
	var meta, end [512]byte
	if err := d.read(meta[:], 0); err != nil {
		return err
	}
	if err := d.walk(meta[:], size); err != nil {
		return err
	}
	if err := d.read(end[:], 0); err != nil {
		return err
	}
	if meta != end {
		return ErrChanged
	}
	return nil
}

func (d *database) read(buf []byte, off int64) error {
	if !d.active() {
		return ErrBudget
	}
	n, err := d.file.ReadAt(buf, off)
	if err != nil && err != io.EOF {
		return ErrRead
	}
	if n != len(buf) {
		return ErrShort
	}
	return nil
}

func u32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
func u16(b []byte) int    { return int(binary.LittleEndian.Uint16(b)) }

func (d *database) walk(meta []byte, size int64) error {
	if u32(meta[12:]) != 0x061561 || u32(meta[16:]) != 9 || meta[25] != 8 ||
		meta[24] != 0 || meta[26] != 0 {
		return ErrUnsupported
	}
	ps := u32(meta[20:])
	if u32(meta[8:]) != 0 || ps < 512 || ps > 65536 || ps&(ps-1) != 0 {
		return ErrInvalid
	}
	pages := uint32(size / int64(ps))
	if size%int64(ps) != 0 || u32(meta[32:]) >= pages {
		return ErrShort
	}
	last, high, low := u32(meta[72:]), u32(meta[76:]), u32(meta[80:])
	if u32(meta[32:]) != pages-1 || last == 0 || last >= pages-1 ||
		high != (1<<bits.Len32(last))-1 || low != high>>1 {
		return ErrInvalid
	}
	if u32(meta[88:]) > MaxRecords+1 {
		return ErrRecords
	}
	d.pageSize = ps
	d.seen = make([]bool, pages)
	d.page = make([]byte, ps)
	d.scratch = make([]byte, ps)
	d.keys = make(map[uint32]bool)
	for bucket := uint32(0); bucket <= last; bucket++ {
		// Each doubling group has its own offset to skip overflow pages.
		shift := u32(meta[96+4*bits.Len32(bucket):])
		if shift == 0 || shift >= pages-bucket {
			return ErrInvalid
		}
		if err := d.chain(bucket + shift); err != nil {
			return err
		}
	}
	// Deleted overflow pages can remain in the database. Only a proven
	// free page is safe to skip. An orphan hash page could hide packages.
	for id := u32(meta[28:]); id != 0; id = u32(d.page[16:]) {
		if err := d.load(id, d.page); err != nil {
			return err
		}
		if d.page[25] != 0 {
			return ErrInvalid
		}
	}
	for i, seen := range d.seen[1:] {
		if i%1024 == 0 && !d.active() {
			return ErrBudget
		}
		if !seen {
			return ErrInvalid
		}
	}
	if uint32(len(d.keys)) != u32(meta[88:]) {
		return ErrInvalid
	}
	return nil
}

// One shared ownership bitmap bounds every chain (including cycles,
// aliases between buckets and references back into a hash page).
func (d *database) load(id uint32, buf []byte) error {
	if id == 0 || id >= uint32(len(d.seen)) || d.seen[id] {
		return ErrInvalid
	}
	d.seen[id] = true
	if err := d.read(buf, int64(id)*int64(d.pageSize)); err != nil {
		return err
	}
	if u32(buf[8:]) != id {
		return ErrInvalid
	}
	return nil
}

func (d *database) chain(id uint32) error {
	var prev uint32
	for id != 0 {
		p := d.page
		if err := d.load(id, p); err != nil {
			return err
		}
		if (p[25] != 13 && p[25] != 2) || u32(p[12:]) != prev {
			return ErrInvalid
		}
		n := u16(p[20:])
		end := len(p)
		if n%2 != 0 || pageHeader+2*n > end {
			return ErrInvalid
		}
		for i := 0; i < n; i += 2 {
			if !d.active() {
				return ErrBudget
			}
			key := u16(p[pageHeader+2*i:])
			value := u16(p[pageHeader+2*i+2:])
			if key+5 != end || value < pageHeader+2*n || value >= key || p[key] != 1 {
				return ErrInvalid
			}
			if err := d.record(u32(p[key+1:]), p[value:key:key]); err != nil {
				return err
			}
			end = value
		}
		if uint16(end) != binary.LittleEndian.Uint16(p[22:]) {
			return ErrInvalid
		}
		prev, id = id, u32(p[16:])
	}
	return nil
}

func (d *database) record(key uint32, value []byte) error {
	if d.keys[key] {
		return ErrInvalid
	}
	if key == 0 {
		// The zero key carries only the next package number.
		if len(value) != 5 || value[0] != 1 {
			return ErrInvalid
		}
		d.keys[0] = true
		return nil
	}
	if len(d.keys) >= MaxRecords && (!d.keys[0] || len(d.keys) > MaxRecords) {
		return ErrRecords
	}
	d.keys[key] = true
	var blob []byte
	switch value[0] {
	case 1:
		blob = value[1:]
	case 3:
		if len(value) != 12 {
			return ErrInvalid
		}
		var err error
		blob, err = d.overflow(u32(value[4:]), u32(value[8:]))
		if err != nil {
			return err
		}
	default:
		return ErrUnsupported
	}
	if !d.yield(blob) {
		return ErrStopped
	}
	return nil
}

func (d *database) overflow(id, length uint32) ([]byte, error) {
	if length > MaxRecord {
		return nil, ErrRecordSize
	}
	if length == 0 || id == 0 || id >= uint32(len(d.seen)) ||
		int64(length) > int64(len(d.seen)-1)*int64(d.pageSize-pageHeader) {
		return nil, ErrInvalid
	}
	if cap(d.blob) < int(length) {
		d.blob = make([]byte, length)
	}
	out := d.blob[:length:length]
	var prev uint32
	for pos := 0; pos < len(out); {
		p := d.scratch
		if err := d.load(id, p); err != nil {
			return nil, err
		}
		n := u16(p[22:])
		if p[25] != 7 || u32(p[12:]) != prev || n == 0 || n > len(p)-pageHeader || n > len(out)-pos {
			return nil, ErrInvalid
		}
		copy(out[pos:], p[pageHeader:pageHeader+n])
		pos += n
		prev, id = id, u32(p[16:])
	}
	if id != 0 {
		return nil, ErrInvalid
	}
	return out, nil
}
