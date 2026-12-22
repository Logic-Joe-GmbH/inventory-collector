package header

import (
	"encoding/binary"
	"testing"
)

func listFields() []field {
	return []field{
		{1116, 4, 3, []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}},
		{1117, 8, 3, []byte("first\x00second\x00BAIT_PERSON\x00")},
		{1118, 8, 2, []byte("/bin/\x00/usr/bin/\x00")},
	}
}

func TestOwned(t *testing.T) {
	q := NewQuestions([]string{"/usr/bin/first", "/usr/bin/second", "/bin/second", "/bin/third"})
	found := make(map[string]bool)
	ok := func() bool { return true }
	if err := q.Owned(basic(listFields()...), found, ok); err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 || !found["/usr/bin/first"] || !found["/bin/second"] {
		t.Fatal("only requested spellings may be returned")
	}
	if err := q.Owned(basic(), found, ok); err != nil {
		t.Fatal("package with no files", err)
	}
	if err := q.Owned(basic(listFields()...), found, func() bool { return false }); err != ErrStopped {
		t.Fatal(err)
	}
}

func TestDamagedFileList(t *testing.T) {
	for _, change := range []func([]field) []field{
		func(f []field) []field { return f[1:] },
		func(f []field) []field { return []field{{1028, 4, 1, []byte{0, 0, 0, 2}}} },
		func(f []field) []field { return f[:2] },
		func(f []field) []field { return append(f, f[0]) },
		func(f []field) []field { f[0].kind = 7; return f },
		func(f []field) []field { f[1].count--; return f },
		func(f []field) []field { f[2].value[0] = 'x'; return f },
		func(f []field) []field { f[1].value[0] = '/'; return f },
		func(f []field) []field { f[2].value[14] = 'x'; return f },
		func(f []field) []field { binary.BigEndian.PutUint32(f[0].value, 2); return f },
		func(f []field) []field { return append(f, text(1027, "BAIT_PATH")) },
	} {
		data := basic(change(listFields())...)
		if err := (Questions{}).Owned(data, map[string]bool{}, func() bool { return true }); err == nil {
			t.Fatal("invalid file list accepted")
		}
	}
}

func FuzzOwnership(f *testing.F) {
	f.Add(basic(listFields()...))
	f.Add(basic())
	f.Fuzz(func(t *testing.T, data []byte) {
		q := NewQuestions([]string{"/bin/second"})
		found := make(map[string]bool)
		_ = q.Owned(data, found, func() bool { return true })
		if len(found) > 0 && (len(found) != 1 || !found["/bin/second"]) {
			t.Fatal("foreign match")
		}
	})
}
