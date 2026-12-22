package header

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

type field struct {
	tag, kind, count uint32
	value            []byte
}

func text(tag uint32, value string) field {
	return field{tag, 6, 1, []byte(value + "\x00")}
}

func number(v uint32) field {
	return field{1003, 4, 1, binary.BigEndian.AppendUint32(nil, v)}
}

func binaryField(tag uint32, b []byte) field {
	return field{tag, 7, uint32(len(b)), b}
}

func basic(extra ...field) []byte {
	return blob(append([]field{
		text(1000, "test-lib++"), text(1001, "1.02~rc1^git"), text(1002, "3.el9_4+1"), text(1022, "x86_64"),
	}, extra...)...)
}

func blob(fields ...field) []byte {
	index := make([]byte, 8+16*len(fields))
	put := binary.BigEndian.PutUint32
	put(index, uint32(len(fields)))
	var data []byte
	for i, f := range fields {
		if f.kind >= 3 && f.kind <= 5 {
			for len(data)%(1<<(f.kind-2)) != 0 {
				data = append(data, 0)
			}
		}
		b := index[8+i*16:]
		put(b, f.tag)
		put(b[4:], f.kind)
		put(b[8:], uint32(len(data)))
		put(b[12:], f.count)
		data = append(data, f.value...)
	}
	put(index[4:], uint32(len(data)))
	return append(index, data...)
}

func parse(t *testing.T, data []byte, want error) Package {
	t.Helper()
	var got Package
	calls := 0
	left := Limits{MaxSize, 1, 100000}
	err := Read(bytes.NewReader(data), int64(len(data)), &left, func(p Package) bool {
		got = p
		calls++
		return true
	})
	if err != want || (err == nil && calls != 1) || (err != nil && calls != 0) {
		t.Fatalf("error %v, want %v, callbacks %d", err, want, calls)
	}
	return got
}

func TestEVR(t *testing.T) {
	for _, tc := range []struct {
		extra []field
		want  string
	}{
		{nil, "1.02~rc1^git-3.el9_4+1"},
		{[]field{number(0)}, "0:1.02~rc1^git-3.el9_4+1"},
		{[]field{number(4294967295)}, "4294967295:1.02~rc1^git-3.el9_4+1"},
	} {
		got := parse(t, basic(tc.extra...), nil)
		if got != (Package{Name: "test-lib++", EVR: tc.want, Arch: "x86_64"}) {
			t.Fatal("package coordinates changed")
		}
	}
}

func TestPublicKey(t *testing.T) {
	for _, id := range []string{"1234abcd", "0123456789abcdef", strings.Repeat("a", 40)} {
		parse(t, blob(text(1000, "gpg-pubkey"), text(1001, id), text(1002, "01020304")), ErrPublicKey)
	}
	parse(t, blob(text(1000, "gpg-pubkey"), text(1001, "bad"), text(1002, "01020304")), ErrCoordinate)
}

func TestIncomplete(t *testing.T) {
	parse(t, nil, ErrEmpty)
	b := basic()
	for i := 1; i < len(b); i++ {
		want := ErrLength
		if i < 8 {
			want = ErrShort
		}
		parse(t, b[:i], want)
	}
	parse(t, append(b, 0), ErrLength)
	parse(t, []byte{0x8e, 0xad, 0xe8, 2, 0, 0, 0, 0}, ErrFormat)
	for i := range 4 {
		fields := []field{text(1000, "test"), text(1001, "1"), text(1002, "2"), text(1022, "noarch")}
		parse(t, blob(append(fields[:i], fields[i+1:]...)...), ErrMissing)
	}
}

func TestDamagedIndex(t *testing.T) {
	for _, tc := range []struct {
		pos int
		val uint32
		err error
	}{
		{0, 0, ErrEntries}, {0, 0xffffffff, ErrEntries}, {4, 0xffffffff, ErrLength},
		{12, 0, ErrType}, {12, 4, ErrType}, {16, 0xffffffff, ErrOffset},
		{20, 2, ErrCount}, {20, 0, ErrCount}, {32, 0, ErrOffset}, {32, 1, ErrString},
	} {
		b := basic()
		binary.BigEndian.PutUint32(b[tc.pos:], tc.val)
		parse(t, b, tc.err)
	}
	parse(t, basic(text(1000, "test")), ErrDuplicate)
	parse(t, basic(text(1003, "1")), ErrType)
	parse(t, basic(text(268, "bait")), ErrType)
	parse(t, basic(field{1003, 4, 2, make([]byte, 8)}), ErrCount)
	parse(t, basic(field{1015, 5, 0xffffffff, make([]byte, 8)}), ErrCount)
	parse(t, basic(field{1015, 10, 1, []byte{0}}), ErrType)
	parse(t, basic(field{1015, 8, 2, []byte("a\x00b")}), ErrString)
	parse(t, basic(field{1011, 6, 1, []byte("unterminated")}), ErrString)
	parse(t, basic(text(1011, strings.Repeat("a", maxText+1))), ErrFieldSize)
	parse(t, basic(binaryField(268, make([]byte, maxPacket+1))), ErrFieldSize)
	b := basic(number(3))
	binary.BigEndian.PutUint32(b[80:], uint32(len(b)-88-3))
	parse(t, b, ErrOffset)
}

func TestSize(t *testing.T) {
	data := basic(binaryField(5000, []byte{1}))
	data = append(data, make([]byte, MaxSize-len(data))...)
	binary.BigEndian.PutUint32(data[4:], MaxSize-88)
	binary.BigEndian.PutUint32(data[84:], uint32(MaxSize-len(basic())-16))
	parse(t, data, nil)
	parse(t, append(data, 0), ErrTooLarge)
}

func TestEntryLimit(t *testing.T) {
	fields := make([]field, maxEntries-4)
	for i := range fields {
		fields[i] = text(5000+uint32(i), "")
	}
	parse(t, basic(fields...), nil)
	parse(t, basic(append(fields, text(9999, ""))...), ErrEntries)
}

type countedReader struct {
	io.ReaderAt
	bytes int
	fail  bool
}

func (r *countedReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.ReaderAt.ReadAt(p, off)
	r.bytes += n
	if r.fail {
		return n, errors.New("bait.injected.invalid")
	}
	return n, err
}

func TestBudget(t *testing.T) {
	b := basic()
	size := int64(len(b))
	for _, tc := range []struct {
		left Limits
		want error
		read int
	}{
		{Limits{size - 1, 1, 4}, ErrBytes, 0},
		{Limits{size, 0, 4}, ErrRecords, 0},
		{Limits{size, 1, 3}, ErrSteps, 8},
		{Limits{size, MaxRecords + 1, 4}, ErrArguments, 0},
		{Limits{size, 1, 4}, ErrStopped, len(b)},
	} {
		r := &countedReader{ReaderAt: bytes.NewReader(b)}
		left := tc.left
		err := Read(r, size, &left, func(Package) bool { return false })
		if err != tc.want || r.bytes != tc.read || left.Bytes != tc.left.Bytes-int64(tc.read) {
			t.Fatalf("unexpected budget result %v after %d bytes", err, r.bytes)
		}
	}
	left := Limits{2 * size, 2, 8}
	for range 2 {
		if err := Read(bytes.NewReader(b), size, &left, func(Package) bool { return true }); err != nil {
			t.Fatal(err)
		}
	}
	if left != (Limits{}) {
		t.Fatal("allowance was not shared")
	}
}

func TestReadErrors(t *testing.T) {
	b := basic()
	for _, tc := range []struct {
		size int64
		fail bool
		want error
	}{
		{int64(len(b)), false, ErrShort},
		{int64(len(b)), true, ErrRead},
		{MaxSize + 1, true, ErrTooLarge},
	} {
		r := &countedReader{ReaderAt: bytes.NewReader(b[:len(b)-1]), fail: tc.fail}
		err := Read(r, tc.size, &Limits{MaxSize + 1, 1, 10}, func(Package) bool {
			t.Fatal("emitted on failure")
			return true
		})
		if err != tc.want || tc.size > MaxSize && r.bytes != 0 {
			t.Fatal("read failure not classified or exceeded size")
		}
	}
}

func TestBait(t *testing.T) {
	const bait = "bait-user@host.invalid"
	data := basic(
		text(1011, bait), text(1015, "packager <"+bait+">"), text(1020, "https://"+bait),
		text(1007, "192.0.2.1"), text(1023, "script-bait"), text(1024, "post-bait"),
		text(1047, "private-bait"), text(5096, "module-bait"), text(269, "hash-bait"),
		field{1004, 9, 2, []byte("summary-bait\x00translation-bait\x00")},
		field{1005, 9, 1, []byte("description-bait\x00")},
		field{1118, 8, 2, []byte("/home/bait/\x00/opt/bait/\x00")},
		field{1117, 8, 1, []byte("credential-bait\x00")},
		field{1044, 9, 2, []byte("test-src-1-2.src.rpm\x00private-bait\x00")},
	)
	want := Package{Name: "test-lib++", EVR: "1.02~rc1^git-3.el9_4+1", Arch: "x86_64", SourceRPM: "test-src-1-2.src.rpm"}
	if parse(t, data, nil) != want {
		t.Fatal("unexpected output from bait header")
	}
	for i := range 5 {
		fields := []field{text(1000, "test"), text(1001, "1"), text(1002, "2"), text(1022, "noarch"), text(1044, "test-1-2.nosrc.rpm")}
		for _, bad := range []string{bait, "/home/bait", "two words", "a\nb", "https://example.invalid"} {
			fields[i] = text(fields[i].tag, bad)
			parse(t, blob(fields...), ErrCoordinate)
		}
	}
	parse(t, blob(text(1000, "192.0.2.1"), text(1001, "1"), text(1002, "2"), text(1022, "noarch")), ErrCoordinate)
	parse(t, basic(text(1044, "bad.src.rpm")), ErrCoordinate)
}
