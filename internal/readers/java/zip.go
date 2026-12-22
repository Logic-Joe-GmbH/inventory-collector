package java

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"path"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	blockSize   = 128 << 10
	maxEntries  = 100000
	maxRead     = 512 << 20
	maxNested   = 64 << 20
	maxMetadata = 64 << 10
	maxRatio    = 100
)

var limit = errors.New("archive limit")

func Limited(err error) bool { return errors.Is(err, limit) }

// The root verifies its mounts on each ReadAt. Keep zip's small reads local.
// The physical read limit is shared by all outer archives at this location.
type blocks struct {
	f      contract.File
	budget contract.Meter
	left   *int64
	start  int64
	data   []byte
}

func (b *blocks) ReadAt(p []byte, off int64) (int, error) {
	size := b.f.Info().Size
	n := 0
	for len(p) > 0 {
		if off < 0 || off >= size {
			return n, io.EOF
		}
		if off < b.start || off >= b.start+int64(len(b.data)) {
			window := int64(min(blockSize, max(1024, len(p))))
			b.start = off
			want := min(size-off, window)
			if want > *b.left || !b.budget.Active() {
				b.data = b.data[:0]
				return n, limit
			}
			*b.left -= want
			b.data = b.data[:want]
			if _, err := b.f.ReadAt(b.data, b.start); err != nil {
				b.data = b.data[:0]
				return n, err
			}
		}
		k := copy(p, b.data[off-b.start:])
		p, off, n = p[k:], off+int64(k), n+k
	}
	return n, nil
}

type totals struct {
	entries   int64
	bytes     int64
	indexOnly bool
}

// The caller reserves 17 MiB for the bounded directory, footer and read
// buffer. Serve zip.NewReader the bytes already checked, then release them
// before descending into any child.
type indexBounds struct {
	src         io.ReaderAt
	start, cost int64
	cache       []byte
}

func (b *indexBounds) ReadAt(p []byte, off int64) (int, error) {
	if b.cache != nil && off >= b.start {
		return bytes.NewReader(b.cache).ReadAt(p, off-b.start)
	}
	if b.src == nil {
		// zip.NewReader may request a footer window wider than the
		// directory. Never fetch the prefix from the server archive.
		if off < 0 || off >= b.start || b.start-off >= int64(len(p)) {
			return 0, zip.ErrFormat
		}
		n := int(b.start - off)
		clear(p[:n])
		got, err := bytes.NewReader(b.cache).ReadAt(p[n:], 0)
		return n + got, err
	}
	return b.src.ReadAt(p, off)
}

// Bound the actual central directory before zip.NewReader allocates file
// records. Never trust the (possibly wrapped) record count by itself. Only
// single-disk archives, no prepended data. ZIP64 is needed for entry counts.
func directory(src io.ReaderAt, size int64, total *totals, meter contract.Meter) (indexBounds, error) {
	if size < 22 {
		return indexBounds{}, zip.ErrFormat
	}
	window := min(size, 1024)
	if total.indexOnly {
		window = 22
	}
	tail := make([]byte, window)
	if _, err := src.ReadAt(tail, size-int64(len(tail))); err != nil {
		return indexBounds{}, err
	}
	u16, u32, u64 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32, binary.LittleEndian.Uint64
	pos := len(tail) - 22
	for pos >= 0 && u32(tail[pos:]) != 0x06054b50 {
		pos--
	}
	if pos < 0 && size > int64(len(tail)) {
		tail = make([]byte, min(size, 65535+22))
		if _, err := src.ReadAt(tail, size-int64(len(tail))); err != nil {
			return indexBounds{}, err
		}
		pos = len(tail) - 22
		for pos >= 0 && u32(tail[pos:]) != 0x06054b50 {
			pos--
		}
	}
	if pos < 0 {
		return indexBounds{}, zip.ErrFormat
	}
	e := tail[pos:]
	if int(u16(e[20:])) != len(e)-22 || u32(e[4:]) != 0 || u16(e[8:]) != u16(e[10:]) {
		return indexBounds{}, zip.ErrFormat
	}
	end := size - int64(len(e))
	count, length, start := int64(u16(e[10:])), int64(u32(e[12:])), int64(u32(e[16:]))
	if count == 65535 || length == 0xffffffff || start == 0xffffffff {
		var d [76]byte
		end -= int64(len(d))
		if end < 0 {
			return indexBounds{}, zip.ErrFormat
		}
		if _, err := src.ReadAt(d[:], end); err != nil {
			return indexBounds{}, err
		}
		if u32(d[:]) != 0x06064b50 || u64(d[4:]) != 44 || u64(d[16:]) != 0 ||
			u64(d[24:]) != u64(d[32:]) || u32(d[56:]) != 0x07064b50 ||
			u32(d[60:]) != 0 || u64(d[64:]) != uint64(end) || u32(d[72:]) != 1 {
			return indexBounds{}, zip.ErrFormat
		}
		count, length, start = int64(u64(d[32:])), int64(u64(d[40:])), int64(u64(d[48:]))
	}
	if count < 0 || count > maxEntries-total.entries || length > 16<<20 {
		return indexBounds{}, limit
	}
	if start < 0 || start > end || length != end-start || count*46 > length {
		return indexBounds{}, zip.ErrFormat
	}
	cache := make([]byte, size-start)
	n := min(len(cache), len(tail))
	copy(cache[len(cache)-n:], tail[len(tail)-n:])
	if len(cache) > n {
		if _, err := src.ReadAt(cache[:len(cache)-n], start); err != nil {
			return indexBounds{}, err
		}
	}
	r := bufio.NewReader(bytes.NewReader(cache[:length]))
	var h [46]byte
	var expanded, packed, used int64
	for i := int64(0); i < count; i++ {
		if !meter.Active() {
			return indexBounds{}, limit
		}
		if _, err := io.ReadFull(r, h[:]); err != nil || u32(h[:]) != 0x02014b50 || u16(h[34:]) != 0 {
			return indexBounds{}, zip.ErrFormat
		}
		compressed, plain := int64(u32(h[20:])), int64(u32(h[24:]))
		if plain > maxRatio*compressed || compressed > start || (!total.indexOnly && plain > maxRead-expanded) ||
			int64(u32(h[42:]))+30+compressed > start || u16(h[28:]) > 4096 {
			return indexBounds{}, limit
		}
		expanded += plain
		packed += compressed
		extra := int(u16(h[28:])) + int(u16(h[30:])) + int(u16(h[32:]))
		if _, err := r.Discard(extra); err != nil {
			return indexBounds{}, zip.ErrFormat
		}
		used += int64(46 + extra)
	}
	if used != length {
		return indexBounds{}, zip.ErrFormat
	}
	if packed > start || expanded > maxRatio*packed || expanded > total.bytes {
		return indexBounds{}, limit
	}
	total.entries += count
	total.bytes -= expanded
	return indexBounds{src: src, start: start, cost: count*512 + length*3, cache: cache}, nil
}

// Read through EOF for zip's size and CRC verification, even for an empty
// payload. The extra byte detects a forged uncompressed length.
func content(f *zip.File, maximum uint64, meter contract.Meter, use func([]byte)) error {
	if f.UncompressedSize64 > maximum || f.CompressedSize64 > maxRead ||
		f.UncompressedSize64 > maxRatio*f.CompressedSize64 {
		return limit
	}
	n := int64(f.UncompressedSize64) + 1
	if !meter.Reserve(n) {
		return limit
	}
	defer meter.Release(n)
	r, err := f.Open()
	if err != nil {
		return err
	}
	data := make([]byte, n)
	got, err := io.ReadFull(r, data)
	closeErr := r.Close()
	if (err != io.ErrUnexpectedEOF && err != io.EOF) || int64(got) != n-1 || closeErr != nil {
		return zip.ErrFormat
	}
	use(data[:got])
	return nil
}

// Archive owns its directory reservation until Close. Only use it inside
// WithFile. Neither the raw zip.Reader nor file handles escape to consumers.
type Archive struct {
	src     io.ReaderAt
	start   int64
	meter   contract.Meter
	cost    int64
	all     *totals
	depth   int
	files   []*zip.File
	byName  map[string]*zip.File
	invalid int
}

// Open shares the physical read allowance across files at this location.
// A partially valid index is useful only to Java, which reports every gap.
// Read rejects invalid indexes, including errors in unrelated entries.
func Open(f contract.File, meter contract.Meter, left *int64) (*Archive, error) {
	size := f.Info().Size
	if size < 0 || size > maxRead || left == nil || !meter.Active() {
		return nil, limit
	}
	*left = min(*left, maxRead)
	src := &blocks{f: f, budget: meter, left: left, data: make([]byte, 0, blockSize)}
	return openIndex(src, size, meter, &totals{bytes: min(maxRead, maxRatio*size)}, 0)
}

// CheckIndex validates only the central directory of a server archive.
// The physical file may be up to 2 GiB. Never expose an Archive, inflate
// entries or debit their declared lengths as actual reads. The same ratio,
// entry count, directory, path, memory and shared read limits still apply.
func CheckIndex(f contract.File, meter contract.Meter, left *int64) error {
	size := f.Info().Size
	if size < 0 || size > 2<<30 || left == nil || !meter.Active() {
		return limit
	}
	src := &indexSource{file: f, meter: meter, left: left, remaining: 17 << 20}
	a, err := openIndex(src, size, meter, &totals{bytes: maxRatio * size, indexOnly: true}, 0)
	if err != nil {
		return err
	}
	defer a.Close()
	if !a.Valid() {
		return zip.ErrFormat
	}
	return nil
}

type indexSource struct {
	file      contract.File
	meter     contract.Meter
	left      *int64
	remaining int64
}

func (s *indexSource) ReadAt(p []byte, off int64) (int, error) {
	n := int64(len(p))
	if n > min(*s.left, s.remaining) || !s.meter.Active() {
		return 0, limit
	}
	*s.left -= n
	s.remaining -= n
	return s.file.ReadAt(p, off)
}

func openIndex(src io.ReaderAt, size int64, meter contract.Meter, all *totals, depth int) (*Archive, error) {
	if depth > 3 {
		return nil, limit
	}
	index, err := directory(src, size, all, meter)
	if err != nil {
		return nil, err
	}
	cost := index.cost
	if !meter.Reserve(cost) {
		return nil, limit
	}
	if all.indexOnly {
		index.src = nil
	}
	z, err := zip.NewReader(&index, size)
	index.cache = nil
	if err != nil {
		meter.Release(cost)
		return nil, zip.ErrFormat
	}
	a := &Archive{src: src, start: index.start, meter: meter, cost: cost, all: all, depth: depth, byName: make(map[string]*zip.File, len(z.File))}
	for _, f := range z.File {
		if _, exists := a.byName[f.Name]; exists {
			a.byName[f.Name] = nil
		} else {
			a.byName[f.Name] = f
		}
	}
	for _, f := range z.File {
		if !meter.Active() {
			a.Close()
			return nil, limit
		}
		name := f.Name
		clean := strings.TrimSuffix(name, "/")
		dir := clean != name
		if clean == "" || clean == "." || path.IsAbs(name) || path.Clean(clean) != clean ||
			strings.ContainsAny(name, "\\:\x00") || strings.Contains(name, "..") || a.byName[name] != f ||
			f.Flags&1 != 0 || (f.Method != zip.Store && f.Method != zip.Deflate) ||
			(!dir && !f.Mode().IsRegular()) || (dir && !f.Mode().IsDir()) {
			delete(a.byName, name)
			a.invalid++
			continue
		}
		if dir {
			delete(a.byName, name)
			continue
		}
		a.files = append(a.files, f)
	}
	return a, nil
}

// Invalid entries are never accessible. Metadata consumers must reject
// the entire index. Java can still report valid siblings alongside gaps.
func (a *Archive) Valid() bool { return a.meter != nil && a.invalid == 0 && len(a.files) != 0 }

func (a *Archive) Close() {
	if a.meter != nil {
		a.meter.Release(a.cost)
		*a = Archive{}
	}
}

// Has tests presence without reading the entry. A missing fallback is
// distinguishable from a present descriptor whose checksum or size is bad.
func (a *Archive) Has(name string) bool {
	return a.Valid() && a.meter.Active() && a.byName[name] != nil
}

// Read delivers one verified metadata entry during the reservation only.
func (a *Archive) Read(name string, maximum uint64, use func([]byte)) error {
	if !a.Valid() {
		return zip.ErrFormat
	}
	return a.read(name, maximum, use)
}

func (a *Archive) read(name string, maximum uint64, use func([]byte)) error {
	f := a.byName[name]
	if f == nil {
		return zip.ErrFormat
	}
	if !a.meter.Active() {
		return limit
	}
	return content(f, min(maximum, maxMetadata), a.meter, use)
}

func (a *Archive) nested(name string, visit func(io.ReaderAt, int64, *totals)) error {
	if a.depth >= 3 {
		return limit
	}
	f := a.byName[name]
	if f == nil || !a.meter.Active() {
		return limit
	}
	if f.Method == zip.Store {
		if f.UncompressedSize64 > maxNested {
			return limit
		}
		size := int64(f.UncompressedSize64)
		off, err := f.DataOffset()
		if err != nil {
			return err
		}
		if f.CompressedSize64 != f.UncompressedSize64 || off < 0 || off > a.start-size {
			return zip.ErrFormat
		}
		// Its bytes are already charged in the parent directory. Only
		// additional expansion consumes more of the shared allowance.
		left := a.all.bytes
		a.all.bytes += size
		visit(io.NewSectionReader(a.src, off, size), size, a.all)
		a.all.bytes = min(left, a.all.bytes)
		return nil
	}
	return content(f, maxNested, a.meter, func(data []byte) {
		visit(bytes.NewReader(data), int64(len(data)), a.all)
	})
}
