package java

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func stored(t *testing.T, pairs ...string) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for i := 0; i < len(pairs); i += 2 {
		member, err := w.CreateHeader(&zip.FileHeader{Name: pairs[i], Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(member, pairs[i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestStoredSection(t *testing.T) {
	inner := stored(t, pomName, pomData, "ignored.bin", string(make([]byte, 2<<20)))
	outer := stored(t, "lib/app.jar", string(inner))
	m := &allowance{room: 128 << 10}
	left := int64(64 << 10)
	a, err := Open(fixtureFile{Reader: bytes.NewReader(outer)}, m, &left)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	a.all.bytes = 0 // all capacity already charged by the outer directory
	visited := false
	err = a.nested("lib/app.jar", func(src io.ReaderAt, size int64, all *totals) {
		var beyond [1]byte
		if n, err := src.ReadAt(beyond[:], size); n != 0 || err != io.EOF {
			t.Fatal("read outside member")
		}
		nested, err := openIndex(src, size, m, all, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer nested.Close()
		err = nested.Read(pomName, maxMetadata, func(data []byte) {
			visited = string(data) == pomData
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	if err != nil || !visited || a.all.bytes != 0 {
		t.Fatal("stored section", err, visited, a.all.bytes)
	}
}

func TestStoredBounds(t *testing.T) {
	data := stored(t, "inner.jar", "data")
	central := bytes.Index(data, []byte("PK\x01\x02"))
	for _, offset := range []int{28, central + 24} {
		raw := bytes.Clone(data)
		if offset == 28 {
			binary.LittleEndian.PutUint16(raw[offset:], 60000) // local extra length
		} else {
			binary.LittleEndian.PutUint32(raw[offset:], 5) // mismatched stored size
		}
		left := int64(maxRead)
		a, err := Open(fixtureFile{Reader: bytes.NewReader(raw)}, meter{}, &left)
		if err == nil {
			err = a.nested("inner.jar", func(io.ReaderAt, int64, *totals) { t.Fatal("bad offset or size") })
			a.Close()
		}
		if err == nil {
			t.Fatal("missing gap")
		}
	}
}
