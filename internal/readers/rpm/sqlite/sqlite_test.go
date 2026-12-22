package sqlite

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func stable() (State, error) { return State{}, nil }
func accept([]byte) bool     { return true }

func budget() Limits {
	return Limits{Bytes: MaxFileSize + 200, Records: MaxRecords, Steps: 3_000_000}
}

func scan(data []byte, yield func([]byte) bool) error {
	return Read(bytes.NewReader(data), int64(len(data)), budget(), stable, yield)
}

func TestEmptyOrMissing(t *testing.T) {
	db := empty(pageSize)
	if err := scan(db, func([]byte) bool { t.Fatal("unexpected row"); return false }); err != nil {
		t.Fatal(err)
	}
	fill(db[:pageSize], 100, 0)
	if err := scan(db, accept); err != ErrNoPackages {
		t.Fatalf("missing table: %v", err)
	}
}

func TestStale(t *testing.T) {
	for _, tc := range []struct {
		state State
		want  error
	}{
		{State{WALBytes: 1}, ErrWAL},
		{State{WALBytes: 61832}, ErrWAL},
		{State{ActiveJournal: true}, ErrJournal},
		{State{Changed: true}, ErrChanged},
		{State{WALBytes: -1}, ErrState},
	} {
		for _, when := range []int{1, 2} {
			probes, rows := 0, 0
			db := single(pageSize, 10)
			if tc.want == ErrJournal {
				db[18], db[19] = 1, 1
			}
			err := Read(bytes.NewReader(db), int64(len(db)), budget(), func() (State, error) {
				probes++
				if probes == when {
					return tc.state, nil
				}
				return stable()
			}, func([]byte) bool {
				rows++
				return true
			})
			if err != tc.want || rows != when-1 || probes != when {
				t.Fatalf("probe %d: %v, %d rows, %d probes", when, err, rows, probes)
			}
		}
	}
	db := single(pageSize, 8)
	if err := scan(db, func([]byte) bool {
		db[24]++
		return true
	}); err != ErrChanged {
		t.Fatalf("changed file: %v", err)
	}
	if err := Read(bytes.NewReader(db), int64(len(db)), budget(), nil, accept); err != ErrState {
		t.Fatalf("absent probe: %v", err)
	}
}

func TestFileSize(t *testing.T) {
	db := empty(pageSize)
	for _, tc := range []struct {
		size int64
		want error
	}{
		{0, ErrShort}, {-1, ErrShort}, {99, ErrShort},
		{int64(len(db) - 1), ErrShort},
		{MaxFileSize + 1, ErrFileSize}, {1<<63 - 1, ErrFileSize},
	} {
		if err := Read(bytes.NewReader(db), tc.size, budget(), stable, accept); err != tc.want {
			t.Fatalf("size %d: %v", tc.size, err)
		}
	}
	// Unrelated pages are not read, even at the hard limit.
	put32(db[28:], MaxFileSize/pageSize)
	if err := Read(bytes.NewReader(db), MaxFileSize, budget(), stable, accept); err != nil {
		t.Fatal(err)
	}
}

func TestPageAndBlobSizes(t *testing.T) {
	for _, page := range []int{512, 4096, 65536} {
		for _, n := range []int{0, 1, page - 39, page - 38, page - 4, page*3 + 19, 65000} {
			db := single(page, n)
			if n%2 == 0 {
				db[18], db[19] = 1, 1
			}
			rows := 0
			err := scan(db, func(b []byte) bool {
				rows++
				if len(b) != n || cap(b) != n {
					t.Fatalf("size %d: %d / %d", n, len(b), cap(b))
				}
				for i, v := range b {
					if v != byte(i) {
						t.Fatalf("wrong byte at %d", i)
					}
				}
				return true
			})
			if err != nil || rows != 1 {
				t.Fatalf("page %d blob %d: %v, %d rows", page, n, err, rows)
			}
		}
	}
	for _, n := range []int{MaxBlobSize, MaxBlobSize + 1} {
		err := scan(single(4096, n), accept)
		if (n == MaxBlobSize && err != nil) || (n > MaxBlobSize && err != ErrRecordSize) {
			t.Fatalf("blob %d: %v", n, err)
		}
	}
}

func TestLimits(t *testing.T) {
	db := branch()
	for _, tc := range []struct {
		change func(*Limits)
		want   error
	}{
		{func(l *Limits) { l.Bytes = 4*pageSize + 199 }, ErrBytes},
		{func(l *Limits) { l.Records = 1 }, ErrRecords},
		{func(l *Limits) { l.Steps = 3 }, ErrSteps},
		{func(l *Limits) { l.Active = func() bool { return false } }, ErrInactive},
	} {
		l := budget()
		tc.change(&l)
		if err := Read(bytes.NewReader(db), int64(len(db)), l, stable, accept); err != tc.want {
			t.Fatalf("want %v, got %v", tc.want, err)
		}
	}
	calls := 0
	err := scan(db, func([]byte) bool {
		calls++
		return false
	})
	if err != ErrStopped || calls != 1 {
		t.Fatalf("stop: %v, %d calls", err, calls)
	}
}

func TestHardRecordLimit(t *testing.T) {
	const page = 16384
	const batch = 1000
	const leaves = MaxRecords/batch + 1
	db := append(empty(page), make([]byte, leaves*page)...)
	put32(db[28:], 3+leaves)
	var children [][]byte
	for i := range leaves {
		id := 4 + i
		var cells [][]byte
		for j := range batch {
			key := i*batch + j + 1
			cells = append(cells, leafCell(key, []byte{3, 0, 14, 1}))
			if key > MaxRecords {
				break
			}
		}
		fill(db[(id-1)*page:id*page], 0, 0, cells...)
		if i < leaves-1 {
			children = append(children, append([]byte{0, 0, 0, byte(id)}, enc((i+1)*batch)...))
		}
	}
	fill(db[page:2*page], 0, 3+leaves, children...)
	l := budget()
	l.Records++
	count := 0
	err := Read(bytes.NewReader(db), int64(len(db)), l, stable, func([]byte) bool {
		count++
		return true
	})
	if err != ErrRecords || count != MaxRecords {
		t.Fatalf("got %d rows and %v", count, err)
	}
}

func TestDepthAndSchema(t *testing.T) {
	db := append(empty(pageSize), make([]byte, maxDepth*pageSize)...)
	put32(db[28:], 3+maxDepth)
	id := 2
	for i := range maxDepth {
		fill(db[(id-1)*pageSize:id*pageSize], 0, 2, []byte{0, 0, 0, byte(4 + i), byte(100 - i)})
		id = 4 + i
	}
	if err := scan(db, accept); err != ErrDepth {
		t.Fatalf("depth: %v", err)
	}
	fill(db[:pageSize], 100, 0, append(enc(maxSchemaSize+1), 1))
	if err := scan(db, accept); err != ErrSchema {
		t.Fatalf("schema: %v", err)
	}
}

func TestFreelist(t *testing.T) {
	db := append(empty(pageSize), make([]byte, 2*pageSize)...)
	put32(db[28:], 5)
	put32(db[32:], 4)
	put32(db[36:], 2)
	put32(db[3*pageSize+4:], 1)
	put32(db[3*pageSize+8:], 5)
	if err := scan(db, accept); err != nil {
		t.Fatal(err)
	}
	put32(db[3*pageSize+8:], 2)
	if err := scan(db, accept); err != ErrInvalid {
		t.Fatalf("free root page: %v", err)
	}
}

func TestInvalidPages(t *testing.T) {
	const root = pageSize
	const child = 3 * pageSize
	for _, tc := range []struct {
		name string
		edit func([]byte)
		want error
	}{
		{"magic", func(p []byte) { p[14]++ }, ErrUnsupported},
		{"format", func(p []byte) { p[19] = 3 }, ErrUnsupported},
		{"schema", func(p []byte) { p[47]++ }, ErrUnsupported},
		{"encoding", func(p []byte) { p[59]++ }, ErrUnsupported},
		{"understated page count", func(p []byte) { put32(p[28:], 4) }, ErrInvalid},
		{"page size", func(p []byte) { put16(p[16:], 513) }, ErrInvalid},
		{"page count", func(p []byte) { put32(p[28:], 6) }, ErrShort},
		{"cell count", func(p []byte) { put16(p[child+3:], 0) }, ErrInvalid},
		{"cell range", func(p []byte) { put16(p[child+8:], 65535) }, ErrInvalid},
		{"too many cells", func(p []byte) { put16(p[child+3:], 65535) }, ErrInvalid},
		{"free block overlaps", func(p []byte) { put16(p[child+1:], 504) }, ErrInvalid},
		{"fragment count", func(p []byte) { p[child+7] = 1 }, ErrInvalid},
		{"wrong type", func(p []byte) { p[child] = 10 }, ErrInvalid},
		{"loop", func(p []byte) { put32(p[root+8:], 2) }, ErrInvalid},
		{"alias", func(p []byte) { put32(p[root+8:], 4) }, ErrInvalid},
		{"past EOF", func(p []byte) { put32(p[root+8:], 6) }, ErrInvalid},
		{"null", func(p []byte) { put32(p[root+8:], 0) }, ErrInvalid},
		{"other root", func(p []byte) { put32(p[root+8:], 3) }, ErrInvalid},
		{"key outside range", func(p []byte) { p[child+pageSize-7] = 2 }, ErrInvalid},
		{"freelist alias", func(p []byte) { put32(p[32:], 5); put32(p[36:], 1) }, ErrInvalid},
		{"bad declaration", func(p []byte) { p[bytes.Index(p, []byte("hnum"))]++ }, ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := branch()
			tc.edit(db)
			if err := scan(db, accept); err != tc.want {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

func TestPageCountWithMismatchedCounters(t *testing.T) {
	db := branch()
	db[95]++
	for _, stored := range []int{0, 1, 5, 6} {
		put32(db[28:], stored)
		var rows []string
		err := scan(db, func(b []byte) bool {
			rows = append(rows, string(b))
			return true
		})
		if err != nil || len(rows) != 2 || rows[0] != "one" || rows[1] != "two" {
			t.Fatalf("stored count %d: %v, %d rows", stored, err, len(rows))
		}
	}
	if err := scan(db[:len(db)-1], accept); err != ErrShort {
		t.Fatalf("partial page: %v", err)
	}
	if err := scan(db, func([]byte) bool {
		db[24] = 2
		return true
	}); err != ErrChanged {
		t.Fatalf("header changed during scan: %v", err)
	}
}

func TestInvalidOverflow(t *testing.T) {
	for _, next := range []int{0, 1, 2, 3, 4, 9999} {
		db := single(pageSize, 1800)
		put32(db[3*pageSize:], next)
		if err := scan(db, accept); err != ErrInvalid {
			t.Fatalf("page %d: %v", next, err)
		}
	}
	db := single(pageSize, 1800)
	put32(db[len(db)-pageSize:], 4)
	if err := scan(db, accept); err != ErrInvalid {
		t.Fatalf("extra tail: %v", err)
	}
	for _, n := range []int{len(db), len(db) + 1, MaxBlobSize + 7} {
		cell := append(enc(n), 1, 0, 0, 0, 0)
		fill(db[pageSize:2*pageSize], 0, 0, cell)
		if err := scan(db, accept); err != ErrInvalid && err != ErrRecordSize {
			t.Fatalf("impossible length %d: %v", n, err)
		}
	}
}

func TestInvalidRecords(t *testing.T) {
	for _, data := range [][]byte{
		{0x80}, {1}, {3, 0}, {3, 1, 12, 0}, {3, 0, 13}, {3, 0, 10},
		{4, 0, 12, 12}, {3, 0, 12, 99}, {3, 0, 14},
		{11, 0, 255, 255, 255, 255, 255, 255, 255, 255, 254},
	} {
		db := empty(pageSize)
		fill(db[pageSize:2*pageSize], 0, 0, leafCell(1, data))
		if err := scan(db, accept); err != ErrInvalid {
			t.Fatalf("invalid record: %v", err)
		}
	}
}

type failedReader struct{ err error }

func (r failedReader) ReadAt([]byte, int64) (int, error) { return 0, r.err }

func TestBaitOnlyBlob(t *testing.T) {
	db := branch()
	// Unrelated schema text, other data, page slack and driver errors.
	copy(db[bytes.Index(db, []byte("CREATE TABLE sqlite_sequence")):], "BAIT_SQL")
	copy(db[2*pageSize:], "BAIT_PERSON BAIT_CREDENTIAL")
	copy(db[3*pageSize+32:], "BAIT_ADDRESS BAIT_PATH")
	var got []string
	err := scan(db, func(blob []byte) bool {
		got = append(got, string(blob[:cap(blob)]))
		return true
	})
	if err != nil || len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatal("only the two exact blobs may leave the decoder")
	}
	bait := errors.New("BAIT_PATH")
	if err := Read(failedReader{bait}, 512, budget(), stable, accept); err != ErrRead {
		t.Fatal("read error escaped")
	}
	if err := Read(failedReader{io.EOF}, 512, budget(), stable, accept); err != ErrShort {
		t.Fatal("early EOF not detected")
	}
	probe := func() (State, error) { return State{}, bait }
	if err := Read(bytes.NewReader(db), int64(len(db)), budget(), probe, accept); err != ErrState {
		t.Fatal("probe error escaped")
	}
}

func FuzzRead(f *testing.F) {
	for _, seed := range [][]byte{
		nil, empty(512), single(512, 13), single(512, 1800), branch(), single(4096, 11940),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			t.Skip()
		}
		l := Limits{Bytes: 256<<10 + 200, Records: 100, Steps: 2000}
		rows := 0
		err := Read(bytes.NewReader(data), int64(len(data)), l, stable, func(blob []byte) bool {
			rows++
			if rows > l.Records || len(blob) > MaxBlobSize || len(blob) != cap(blob) {
				t.Fatal("unbounded output")
			}
			return true
		})
		if err == nil && len(data) < 1024 {
			t.Fatal("accepted incomplete database")
		}
	})
}
