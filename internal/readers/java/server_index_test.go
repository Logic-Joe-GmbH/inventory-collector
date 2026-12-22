package java

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

// Model a large JAR with a tiny real directory and an inaccessible body.
type directoryFile struct {
	fixtureFile
	start int64
	t     *testing.T
}

func (f directoryFile) Info() fsaccess.Info {
	return fsaccess.Info{Size: f.start + f.Size()}
}

func (f directoryFile) ReadAt(buf []byte, off int64) (int, error) {
	if off < f.start {
		f.t.Fatal("server payload accessed")
	}
	return f.Reader.ReadAt(buf, off-f.start)
}

type footerWindow struct{ directoryFile }

func (f footerWindow) ReadAt(buf []byte, off int64) (int, error) {
	n := min(int64(len(buf)), max(0, f.start-off))
	clear(buf[:n])
	got, err := f.Reader.ReadAt(buf[n:], off+n-f.start)
	return int(n) + got, err
}

func TestServerIndexOnly(t *testing.T) {
	body := pack(t, "server.class", "data")
	tail := []byte(body[strings.Index(body, "PK\x01\x02"):])
	put := binary.LittleEndian.PutUint32
	put(tail[20:], 250<<20)
	put(tail[24:], 560<<20)
	for _, start := range []int64{255 << 20, 600 << 20} {
		put(tail[len(tail)-6:], uint32(start))
		f := directoryFile{fixtureFile{Reader: bytes.NewReader(tail)}, start, t}
		left := int64(len(tail))
		m := &allowance{room: 1 << 20}
		if err := CheckIndex(f, m, &left); err != nil || left != 0 || m.room != 1<<20 {
			t.Fatal("index only", err, left, m.room)
		}
		left = int64(len(tail) - 1)
		if !Limited(CheckIndex(f, m, &left)) {
			t.Fatal("read allowance")
		}
		left = maxRead
		if !Limited(CheckIndex(f, &allowance{}, &left)) {
			t.Fatal("memory allowance")
		}
		left = maxRead
		if start > maxRead {
			if _, err := Open(f, m, &left); !Limited(err) {
				t.Fatal("ordinary archive size limit")
			}
		}
	}
	// The ordinary directory still caps total expansion, even for a
	// physical file that fits. No large allocation is needed.
	left := int64(maxRead)
	f := directoryFile{fixtureFile{Reader: bytes.NewReader(tail)}, 600 << 20, t}
	if _, err := directory(footerWindow{f}, f.Info().Size, &totals{bytes: maxRead}, meter{}); !Limited(err) {
		t.Fatal("ordinary expansion limit")
	}
	put(tail[20:], 1)
	if !Limited(CheckIndex(f, meter{}, &left)) {
		t.Fatal("server ratio")
	}
	f.start = 2 << 30
	if !Limited(CheckIndex(f, meter{}, &left)) {
		t.Fatal("server size limit")
	}
}

func TestDescriptorPresence(t *testing.T) {
	const entry = "META-INF/module-isolated.xml"
	for _, tc := range []struct {
		body string
		want bool
	}{
		{pack(t, entry, "data"), true},
		{pack(t, entry, "data", entry, "data"), false},
		{pack(t, entry, "data", "../broken", "data"), false},
	} {
		left := int64(maxRead)
		f := fixtureFile{Reader: bytes.NewReader([]byte(tc.body))}
		if (CheckIndex(f, meter{}, &left) == nil) != tc.want {
			t.Fatal("invalid index")
		}
		a, err := Open(f, meter{}, &left)
		if err != nil {
			t.Fatal(err)
		}
		if a.Has(entry) != tc.want || a.Has("module.xml") {
			t.Fatal("ambiguous descriptor")
		}
		a.Close()
		if a.Has(entry) {
			t.Fatal("closed index")
		}
	}
}
