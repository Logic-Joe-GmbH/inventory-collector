package java

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

type allowance struct {
	meter
	room int64
}

func (m *allowance) Reserve(n int64) bool {
	if n > m.room {
		return false
	}
	m.room -= n
	return true
}

func (m *allowance) Release(n int64) { m.room += n }

func TestArchiveIndex(t *testing.T) {
	const entry = "module.xml"
	valid := pack(t, entry, "test")
	bad := []string{pack(t, entry, "a", entry, "b"), pack(t), valid[:len(valid)-1], pack(t, entry, strings.Repeat("x", 1<<20))}
	for _, name := range []string{"/file", "../file", "a/../file", "a//file", "./file", "a\\b", "a:b", "a\x00b", strings.Repeat("x", 4097)} {
		bad = append(bad, pack(t, entry, "test", name, "data"))
	}
	for offset, value := range map[int]uint16{8: 1, 10: 12, 38: 0120777 & 65535} {
		data := []byte(valid)
		start := strings.Index(valid, "PK\x01\x02")
		if offset == 38 {
			data[start+5] = 3
			offset += 2
		}
		binary.LittleEndian.PutUint16(data[start+offset:], value)
		bad = append(bad, string(data))
	}
	for i, data := range bad {
		left := int64(maxRead)
		a, err := Open(fixtureFile{Reader: bytes.NewReader([]byte(data))}, meter{}, &left)
		if err == nil {
			if a.Valid() || a.Read(entry, maxMetadata, func([]byte) { t.Fatal("delivered invalid metadata") }) == nil {
				t.Fatal("index accepted", i)
			}
			a.Close()
		}
	}
}

func TestArchiveLimits(t *testing.T) {
	data := pack(t, "file", "abc")
	f := fixtureFile{Reader: bytes.NewReader([]byte(data))}
	left := int64(len(data) - 1)
	if _, err := Open(f, meter{}, &left); !Limited(err) {
		t.Fatal("read allowance")
	}
	left = maxRead
	if _, err := Open(f, &allowance{}, &left); !Limited(err) {
		t.Fatal("directory reservation")
	}
	b := &allowance{room: maxRead}
	a, err := Open(f, b, &left)
	if err != nil || b.room >= maxRead {
		t.Fatal("directory")
	}
	if err := a.Read("file", 2, nil); !Limited(err) {
		t.Fatal("caller cap")
	}
	var got string
	if err := a.Read("file", 3, func(p []byte) { got = string(p) }); err != nil || got != "abc" {
		t.Fatal("exact fit")
	}
	a.depth = 3
	if err := a.nested("file", func(io.ReaderAt, int64, *totals) { t.Fatal("nested") }); !Limited(err) {
		t.Fatal("depth")
	}
	a.Close()
	if b.room != maxRead || a.Valid() {
		t.Fatal("reservation leak")
	}
	var plain strings.Builder
	for i := 0; i <= maxMetadata; i++ {
		plain.WriteByte(byte(i*i + i/251))
	}
	f.Reader = bytes.NewReader([]byte(pack(t, "file", plain.String())))
	a, err = Open(f, meter{}, &left)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Read("file", maxRead, nil); !Limited(err) {
		t.Fatal("fixed cap")
	}
}
