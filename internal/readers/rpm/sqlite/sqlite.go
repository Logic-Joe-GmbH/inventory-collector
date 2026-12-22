// Package sqlite streams the untrusted RPM headers from a SQLite 3 rpmdb.
// Format reference: https://www.sqlite.org/fileformat2.html, sections 1–4.
// It has no filesystem access, SQL engine, locking or recovery machinery.
package sqlite

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	MaxFileSize = 512 << 20
	MaxBlobSize = 16 << 20
	MaxRecords  = 100_000

	maxDepth      = 16
	maxSchemaRows = 4096
	maxSchemaSize = 64 << 10
)

var (
	ErrWAL         = errors.New("sqlite: pending WAL")
	ErrJournal     = errors.New("sqlite: active journal")
	ErrChanged     = errors.New("sqlite: changed")
	ErrState       = errors.New("sqlite: snapshot not verified")
	ErrRead        = errors.New("sqlite: read failed")
	ErrShort       = errors.New("sqlite: incomplete file")
	ErrUnsupported = errors.New("sqlite: unsupported format")
	ErrNoPackages  = errors.New("sqlite: no Packages table")
	ErrInvalid     = errors.New("sqlite: invalid structure")
	ErrFileSize    = errors.New("sqlite: file size limit")
	ErrRecordSize  = errors.New("sqlite: record size limit")
	ErrSchema      = errors.New("sqlite: schema limit")
	ErrDepth       = errors.New("sqlite: tree depth limit")
	ErrBytes       = errors.New("sqlite: byte limit")
	ErrRecords     = errors.New("sqlite: record limit")
	ErrSteps       = errors.New("sqlite: step limit")
	ErrInactive    = errors.New("sqlite: shared budget exhausted")
	ErrStopped     = errors.New("sqlite: stopped by caller")
)

// Limits are remaining allowances for this call. Zero grants nothing.
// Each page, cell, free block and freelist entry costs a step. Active
// optionally checks the caller's shared budget, including its deadline.
type Limits struct {
	Bytes   int64
	Records int
	Steps   int
	Active  func() bool
}

// State is supplied by the owner of the file before and after the scan.
// Changed compares identity, size and timestamps to the original snapshot.
// Fail the probe if sidecars or the original file cannot be verified.
type State struct {
	WALBytes      int64
	ActiveJournal bool
	Changed       bool
}

func check(probe func() (State, error)) error {
	if probe == nil {
		return ErrState
	}
	s, err := probe()
	switch {
	case err != nil || s.WALBytes < 0:
		return ErrState
	case s.WALBytes > 0:
		return ErrWAL
	case s.ActiveJournal:
		return ErrJournal
	case s.Changed:
		return ErrChanged
	}
	return nil
}

// Read calls yield in key order for Packages.blob only. The slice is valid
// only during the call, for the RPM header decoder. False stops the scan.
// Results are provisional: discard on error or failed outer close. Only nil
// proves a complete traversal, including a genuinely empty Packages table.
func Read(r io.ReaderAt, size int64, limits Limits, probe func() (State, error), yield func([]byte) bool) error {
	if err := check(probe); err != nil {
		return err
	}
	if size > MaxFileSize {
		return ErrFileSize
	}
	if size < 100 {
		return ErrShort
	}
	if r == nil || yield == nil {
		return ErrState
	}
	limits.Records = min(limits.Records, MaxRecords)
	d := database{r: r, size: size, limits: limits, yield: yield}
	err := d.scan()
	if final := check(probe); final != nil {
		return final
	}
	return err
}

type database struct {
	r        io.ReaderAt
	size     int64
	limits   Limits
	yield    func([]byte) bool
	header   [100]byte
	pageSize int
	used     []bool // includes reserved pages, unrelated roots and freelist
	ptrmap   bool
	root     uint32
	schema   int
	scratch  []byte
	overflow []byte
}

func (d *database) step() error {
	if d.limits.Active != nil && !d.limits.Active() {
		return ErrInactive
	}
	if d.limits.Steps <= 0 {
		return ErrSteps
	}
	d.limits.Steps--
	return nil
}

func (d *database) readAt(dst []byte, offset int64) error {
	if d.limits.Bytes < int64(len(dst)) {
		return ErrBytes
	}
	d.limits.Bytes -= int64(len(dst))
	n, err := d.r.ReadAt(dst, offset)
	if err != nil && err != io.EOF {
		return ErrRead
	}
	if n != len(dst) {
		return ErrShort
	}
	return nil
}

func (d *database) scan() error {
	var end [100]byte
	if err := d.step(); err != nil {
		return err
	}
	if err := d.readAt(d.header[:], 0); err != nil {
		return err
	}
	err := d.tables(d.header[:])
	if err == ErrStopped || err == ErrSteps || err == ErrInactive || err == ErrBytes {
		return err
	}
	// Check even after a structural failure, which may itself be due to
	// concurrent writes. WAL mode also needs the caller's metadata probe.
	if e := d.readAt(end[:], 0); e != nil {
		if err != nil {
			return err
		}
		return e
	}
	if d.header != end {
		return ErrChanged
	}
	return err
}

func (d *database) tables(h []byte) error {
	if string(h[:16]) != "SQLite format 3\x00" ||
		(h[18] != 1 && h[18] != 2) || h[19] != h[18] ||
		h[20] != 0 || binary.BigEndian.Uint32(h[44:]) != 4 || binary.BigEndian.Uint32(h[56:]) != 1 {
		return ErrUnsupported
	}
	d.pageSize = int(binary.BigEndian.Uint16(h[16:]))
	if d.pageSize == 1 {
		d.pageSize = 65536
	}
	if d.pageSize < 512 || d.pageSize&(d.pageSize-1) != 0 ||
		h[21] != 64 || h[22] != 32 || h[23] != 32 {
		return ErrInvalid
	}
	if d.size%int64(d.pageSize) != 0 {
		return ErrShort
	}
	// SQLite format 1.3.7: differing counters invalidate the stored page
	// count. A change during this scan is checked separately by scan.
	count := uint32(d.size / int64(d.pageSize))
	if binary.BigEndian.Uint32(h[24:]) == binary.BigEndian.Uint32(h[92:]) {
		stored := binary.BigEndian.Uint32(h[28:])
		if stored > count {
			return ErrShort
		}
		if stored != count {
			return ErrInvalid
		}
	}
	if binary.BigEndian.Uint32(h[52:]) > count {
		return ErrInvalid
	}
	d.ptrmap = binary.BigEndian.Uint32(h[52:]) != 0
	d.used = make([]bool, count+1)
	d.scratch = make([]byte, d.pageSize)
	if err := d.freelist(binary.BigEndian.Uint32(h[32:]), binary.BigEndian.Uint32(h[36:])); err != nil {
		return err
	}
	if err := d.walk(1, true); err != nil {
		return err
	}
	if d.root == 0 {
		return ErrNoPackages
	}
	d.used[d.root] = false // reserved when reading sqlite_schema
	return d.walk(d.root, false)
}

// No page can serve two roles. The lock-byte page lies beyond MaxFileSize.
func (d *database) claim(id uint32) error {
	if id == 0 || id >= uint32(len(d.used)) || d.used[id] ||
		(d.ptrmap && id >= 2 && (id-2)%uint32(d.pageSize/5+1) == 0) {
		return ErrInvalid
	}
	d.used[id] = true
	return nil
}

func (d *database) page(id uint32, dst []byte) error {
	if err := d.step(); err != nil {
		return err
	}
	if err := d.claim(id); err != nil {
		return err
	}
	return d.readAt(dst, int64(id-1)*int64(d.pageSize))
}

// Only read freelist trunks. A stale copy of a table on a free page must
// never be accepted as the current inventory.
func (d *database) freelist(id, count uint32) error {
	for id != 0 {
		if id == 1 || count == 0 || count >= uint32(len(d.used)) {
			return ErrInvalid
		}
		if err := d.page(id, d.scratch); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(d.scratch[4:])
		if n >= count || n > uint32(d.pageSize/4-2) {
			return ErrInvalid
		}
		for i := range n {
			if err := d.step(); err != nil {
				return err
			}
			leaf := binary.BigEndian.Uint32(d.scratch[8+4*i:])
			if leaf == 1 || d.claim(leaf) != nil {
				return ErrInvalid
			}
		}
		count -= n + 1
		id = binary.BigEndian.Uint32(d.scratch)
	}
	if count != 0 {
		return ErrInvalid
	}
	return nil
}
