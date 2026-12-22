package bdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

const block = 512

func put(b []byte, n int)   { binary.LittleEndian.PutUint32(b, uint32(n)) }
func short(b []byte, n int) { binary.LittleEndian.PutUint16(b, uint16(n)) }

func image(pages int) []byte {
	p := make([]byte, pages*block)
	put(p[12:], 0x061561)
	put(p[16:], 9)
	put(p[20:], block)
	p[25] = 8
	put(p[32:], pages-1)
	put(p[72:], 1)
	put(p[76:], 1)
	put(p[96:], 1)
	put(p[100:], 1)
	for i := 1; i < pages; i++ {
		b := p[i*block:]
		put(b[8:], i)
		b[25] = 13
		short(b[22:], block)
	}
	return p
}

func item(page []byte, id int, value []byte) {
	n := u16(page[20:])
	start := u16(page[22:]) - 5
	page[start] = 1
	put(page[start+1:], id)
	short(page[26+2*n:], start)
	start -= len(value)
	copy(page[start:], value)
	short(page[28+2*n:], start)
	short(page[20:], n+2)
	short(page[22:], start)
}

func chain() []byte {
	img := image(6)
	put(img[88:], 3)
	a, b := img[block:], img[3*block:]
	put(a[16:], 3)
	put(b[12:], 1)
	item(a, 0, []byte{1, 2, 0, 0, 0})
	item(b, 1, []byte{1, 'a', 'b'})
	item(b, 2, []byte{3, 0, 0, 0, 4, 0, 0, 0, 0xf6, 1, 0, 0})
	for i := 4; i <= 5; i++ {
		p := img[i*block:]
		p[25] = 7
		n := 486
		if i == 4 {
			put(p[16:], 5)
		} else {
			n = 16
			put(p[12:], 4)
		}
		short(p[22:], n)
		for j := range n {
			p[26+j] = byte(i)
		}
	}
	return img
}

func running() bool    { return true }
func take([]byte) bool { return true }

func scan(p []byte) error {
	return Read(bytes.NewReader(p), int64(len(p)), running, take)
}

func TestHash(t *testing.T) {
	img := chain()
	var got [][]byte
	err := Read(bytes.NewReader(img), int64(len(img)), running, func(b []byte) bool {
		got = append(got, bytes.Clone(b))
		return true
	})
	want := append(bytes.Repeat([]byte{4}, 486), bytes.Repeat([]byte{5}, 16)...)
	if err != nil || len(got) != 2 || string(got[0]) != "ab" || !bytes.Equal(got[1], want) {
		t.Fatal("wrong values", err)
	}
	empty := image(3)
	if err := scan(empty); err != nil {
		t.Fatal(err)
	}
	free := image(4)
	put(free[28:], 3)
	free[3*block+25] = 0
	if err := scan(free); err != nil {
		t.Fatal(err)
	}
}

func TestBrokenChains(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func([]byte)
		want error
	}{
		{"byte order", func(p []byte) { binary.BigEndian.PutUint32(p[12:], 0x061561) }, ErrUnsupported},
		{"version", func(p []byte) { put(p[16:], 10) }, ErrUnsupported},
		{"page size", func(p []byte) { put(p[20:], 123) }, ErrInvalid},
		{"mask", func(p []byte) { put(p[76:], 3) }, ErrInvalid},
		{"counter mismatch", func(p []byte) { put(p[88:], 2) }, ErrInvalid},
		{"record limit", func(p []byte) { put(p[88:], 100002) }, ErrRecords},
		{"bucket offset", func(p []byte) { put(p[100:], 0xffffffff) }, ErrInvalid},
		{"hash cycle", func(p []byte) { put(p[3*block+16:], 1) }, ErrInvalid},
		{"orphan", func(p []byte) { put(p[block+16:], 0) }, ErrInvalid},
		{"double use", func(p []byte) { put(p[2*block+16:], 3) }, ErrInvalid},
		{"odd count", func(p []byte) { short(p[block+20:], 1) }, ErrInvalid},
		{"key outside page", func(p []byte) { short(p[block+26:], 65535) }, ErrInvalid},
		{"value in index", func(p []byte) { short(p[block+28:], 26) }, ErrInvalid},
		{"duplicate key", func(p []byte) { put(p[4*block-12:], 1) }, ErrInvalid},
		{"large record", func(p []byte) { put(p[4*block-17:], MaxRecord+1) }, ErrRecordSize},
		{"overflow cycle", func(p []byte) { put(p[4*block+16:], 4) }, ErrInvalid},
		{"overflow alias", func(p []byte) { put(p[4*block+16:], 3) }, ErrInvalid},
		{"overflow past file", func(p []byte) { put(p[4*block+16:], 6) }, ErrInvalid},
		{"overflow short", func(p []byte) { put(p[4*block+16:], 0) }, ErrInvalid},
		{"overflow empty", func(p []byte) { short(p[4*block+22:], 0) }, ErrInvalid},
		{"overflow length", func(p []byte) { short(p[4*block+22:], 487) }, ErrInvalid},
		{"overflow backlink", func(p []byte) { put(p[5*block+12:], 2) }, ErrInvalid},
		{"overflow tail", func(p []byte) { put(p[5*block+16:], 4) }, ErrInvalid},
		{"wrong page", func(p []byte) { put(p[5*block+8:], 3) }, ErrInvalid},
		{"free page conflict", func(p []byte) { put(p[28:], 1) }, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := chain()
			tc.edit(p)
			if err := scan(p); err != tc.want {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

type badReader struct{}

func (badReader) ReadAt([]byte, int64) (int, error) { return 0, errors.New("BAIT_IO") }

func TestLimits(t *testing.T) {
	p := chain()
	for _, n := range []int{0, 1, 511, block * 5, len(p) - 1} {
		if err := scan(p[:n]); err != ErrShort {
			t.Fatalf("size %d: %v", n, err)
		}
	}
	if err := Read(bytes.NewReader(p), MaxFileSize+1, running, take); err != ErrFileSize {
		t.Fatal(err)
	}
	if err := Read(badReader{}, 512, running, take); err != ErrRead {
		t.Fatal("read error escaped")
	}
	if err := Read(bytes.NewReader(p), int64(len(p)), func() bool { return false }, take); err != ErrBudget {
		t.Fatal(err)
	}
	if err := Read(bytes.NewReader(p), int64(len(p)), running, func([]byte) bool { return false }); err != ErrStopped {
		t.Fatal(err)
	}
	if err := Read(bytes.NewReader(p), int64(len(p)), running, func([]byte) bool {
		p[0]++
		return true
	}); err != ErrChanged {
		t.Fatal(err)
	}
}

func FuzzHash(f *testing.F) {
	f.Add(chain())
	f.Add(image(3))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			t.Skip()
		}
		rows := 0
		err := Read(bytes.NewReader(data), int64(len(data)), running, func(b []byte) bool {
			rows++
			if rows > MaxRecords || len(b) > MaxRecord || cap(b) != len(b) {
				t.Fatal("unbounded output")
			}
			return true
		})
		if err == nil && len(data) < 1536 {
			t.Fatal("incomplete database")
		}
	})
}
