// Package header reads one rpmdb Packages value, without the RPM file magic.
// The SQLite and Berkeley DB readers supply the exact extent of each value.
package header

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"io"
	"slices"
)

const (
	MaxSize    = 16 << 20
	MaxRecords = 100_000
	maxEntries = 4096
	maxPacket  = 64 << 10
)

// Limits holds remaining allowances shared across calls. Charge one record per
// attempted blob (including keys and failures), one step per index entry and
// OpenPGP subpacket. The byte limit also bounds all string scans.
type Limits struct {
	Bytes   int64
	Records int
	Steps   int
}

var (
	ErrArguments  = errors.New("rpm: invalid arguments")
	ErrEmpty      = errors.New("rpm: empty blob")
	ErrTooLarge   = errors.New("rpm: header too large")
	ErrBytes      = errors.New("rpm: byte limit")
	ErrRecords    = errors.New("rpm: record limit")
	ErrSteps      = errors.New("rpm: step limit")
	ErrStopped    = errors.New("rpm: callback stopped")
	ErrRead       = errors.New("rpm: read failed")
	ErrShort      = errors.New("rpm: short header")
	ErrLength     = errors.New("rpm: inconsistent length")
	ErrFormat     = errors.New("rpm: unexpected file header")
	ErrEntries    = errors.New("rpm: invalid entry count")
	ErrOffset     = errors.New("rpm: invalid offset")
	ErrType       = errors.New("rpm: invalid type")
	ErrCount      = errors.New("rpm: invalid value count")
	ErrDuplicate  = errors.New("rpm: repeated field")
	ErrString     = errors.New("rpm: missing terminator")
	ErrFieldSize  = errors.New("rpm: field too large")
	ErrMissing    = errors.New("rpm: missing field")
	ErrCoordinate = errors.New("rpm: invalid coordinate")
	ErrPublicKey  = errors.New("rpm: public key record")
	ErrSignature  = errors.New("rpm: malformed signature")
	ErrVersion    = errors.New("rpm: unsupported signature version")
	ErrIssuer     = errors.New("rpm: conflicting issuers")
)

const (
	rsaHeader = 268
	name      = 1000
	version   = 1001
	release   = 1002
	epoch     = 1003
	vendor    = 1011
	arch      = 1022
	sourceRPM = 1044
)

type entry struct {
	tag, kind, offset, count uint32
}

// Read emits exactly one package on success. ErrPublicKey identifies a
// non-package. Count every other failure as a gap, never as absence.
func Read(r io.ReaderAt, size int64, left *Limits, emit func(Package) bool) error {
	if r == nil || left == nil || emit == nil || size < 0 || left.Records > MaxRecords {
		return ErrArguments
	}
	if left.Records <= 0 {
		return ErrRecords
	}
	left.Records--
	switch {
	case size == 0:
		return ErrEmpty
	case size < 8:
		return ErrShort
	case size > MaxSize:
		return ErrTooLarge
	case size > left.Bytes:
		return ErrBytes
	}

	var intro [8]byte
	if err := left.readAt(r, intro[:], 0); err != nil {
		return err
	}
	n, length := binary.BigEndian.Uint32(intro[:]), binary.BigEndian.Uint32(intro[4:])
	if n>>8 == 0x8eade8 {
		return ErrFormat
	}
	if n == 0 || n > maxEntries {
		return ErrEntries
	}
	start := 8 + int64(n)*16
	if start+int64(length) != size {
		return ErrLength
	}
	if left.Steps < int(n) {
		return ErrSteps
	}
	left.Steps -= int(n)
	index := make([]byte, 16*n)
	if err := left.readAt(r, index, 8); err != nil {
		return err
	}
	entries, err := checkIndex(index, length)
	if err != nil {
		return err
	}
	data := make([]byte, length)
	if err := left.readAt(r, data, start); err != nil {
		return err
	}
	fields := metadata{text: make(map[uint32]string)}
	for i, e := range entries {
		end := length
		if i+1 < len(entries) {
			end = entries[i+1].offset
		}
		if err := fields.take(e, data[e.offset:end], left); err != nil {
			return err
		}
	}
	pkg, err := fields.packageInfo()
	if err != nil {
		return err
	}
	if !emit(pkg) {
		return ErrStopped
	}
	return nil
}

func (left *Limits) readAt(r io.ReaderAt, b []byte, off int64) error {
	n, err := r.ReadAt(b, off)
	left.Bytes -= int64(min(max(n, 0), len(b)))
	if err != nil && err != io.EOF || n < 0 || n > len(b) {
		return ErrRead
	}
	if n != len(b) {
		return ErrShort
	}
	return nil
}

// Validate even ignored entries structurally. Sorting by data position puts
// the immutable region trailer in its physical place and confines each scan
// to one disjoint span. No string can borrow another tag's terminator.
func checkIndex(index []byte, length uint32) ([]entry, error) {
	entries := make([]entry, len(index)/16)
	seen := make(map[uint32]bool)
	for i := range entries {
		b := index[16*i:]
		u32 := binary.BigEndian.Uint32
		e := entry{u32(b), u32(b[4:]), u32(b[8:]), u32(b[12:])}
		entries[i] = e
		if e.offset >= length {
			return nil, ErrOffset
		}
		switch e.tag {
		case epoch:
			if e.kind != 4 {
				return nil, ErrType
			}
			if e.count != 1 {
				return nil, ErrCount
			}
		case rsaHeader:
			if e.kind != 7 {
				return nil, ErrType
			}
			if e.count > maxPacket {
				return nil, ErrFieldSize
			}
		case name, version, release, vendor, arch, sourceRPM:
			if e.kind != 6 && e.kind != 9 {
				return nil, ErrType
			}
		default:
			continue
		}
		if seen[e.tag] {
			return nil, ErrDuplicate
		}
		seen[e.tag] = true
	}
	slices.SortFunc(entries, func(a, b entry) int { return cmp.Compare(a.offset, b.offset) })
	width := [...]uint32{0, 1, 1, 2, 4, 8, 1, 1, 1, 1}
	for i, e := range entries {
		if e.kind == 0 || e.kind >= uint32(len(width)) {
			return nil, ErrType
		}
		end := length
		if i+1 < len(entries) {
			end = entries[i+1].offset
		}
		if end == e.offset || e.offset%width[e.kind] != 0 {
			return nil, ErrOffset
		}
		if e.count == 0 || e.count > (end-e.offset)/width[e.kind] || e.kind == 6 && e.count != 1 {
			return nil, ErrCount
		}
	}
	return entries, nil
}

func (m *metadata) take(e entry, span []byte, left *Limits) error {
	switch e.kind {
	case 6, 8, 9:
		first := bytes.IndexByte(span, 0)
		if first < 0 || e.count > 1 && bytes.Count(span, []byte{0}) < int(e.count) {
			return ErrString
		}
		switch e.tag {
		case name, version, release, vendor, arch, sourceRPM:
			if first > maxText {
				return ErrFieldSize
			}
			m.text[e.tag] = string(span[:first])
		}
	case 4:
		if e.tag == epoch {
			m.epoch = binary.BigEndian.Uint32(span)
			m.hasEpoch = true
		}
	case 7:
		if e.tag == rsaHeader {
			id, err := issuer(span[:e.count], left)
			if err != nil {
				return err
			}
			m.keyID = id
		}
	}
	return nil
}
