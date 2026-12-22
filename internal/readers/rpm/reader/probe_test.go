//go:build rpmprobe

package reader

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/bdb"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/header"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/rpm/sqlite"
)

// Run only in a temporary worktree with the two pinned UBI images.
// No file contents, package names, paths or identities in diagnostics.

//go:embed ubi8.probe
var ubi8 []byte

//go:embed ubi9.probe
var ubi9 []byte

func TestImageProbe(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		data       []byte
		rows       int
	}{
		{"UBI8", db, ubi8, 185},
		{"UBI9", sql, ubi9, 188},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newView()
			v.put(locations()[0]+tc.kind, tc.data, 42)
			result := read(v.input())
			matched, ownErr := owned(v.input(), []string{"/usr/bin/bash", "/usr/bin/BAIT_UNOWNED"})
			t.Logf("bytes=%d status=%s packages=%d skipped=%d owned=%d ownershipError=%v",
				len(tc.data), result.Status, len(result.Components), result.Skipped, len(matched), ownErr)
			r := bytes.NewReader(tc.data)
			rows, keys := 0, 0
			left := header.Limits{Bytes: 512 << 20, Records: 100000, Steps: 20000000}
			problems := make(map[error]int)
			check := func(b []byte) bool {
				rows++
				err := header.Read(bytes.NewReader(b), int64(len(b)), &left, func(header.Package) bool { return true })
				if err == header.ErrPublicKey {
					keys++
				} else if err != nil {
					problems[err]++
				} else if err := (header.Questions{}).Owned(b, map[string]bool{}, v.Active); err != nil {
					problems[err]++
				}
				return true
			}
			var err error
			if tc.kind == sql {
				t.Logf("header counters equal=%t", bytes.Equal(tc.data[24:28], tc.data[92:96]))
				err = sqlite.Read(r, r.Size(), sqlite.Limits{Bytes: 1 << 29, Records: 100000, Steps: 4000000},
					func() (sqlite.State, error) { return sqlite.State{}, nil }, check)
			} else {
				u := binary.LittleEndian.Uint32
				t.Logf("buckets=%d spares=%d/%d elements=%d flags=%d", u(tc.data[72:])+1,
					u(tc.data[96:]), u(tc.data[100:]), u(tc.data[88:]), tc.data[26])
				err = bdb.Read(r, r.Size(), v.Active, check)
			}
			t.Logf("rows=%d keys=%d database=%v issues=%v", rows, keys, err, problems)
			if err != nil || len(problems) != 0 || rows != tc.rows || keys != 2 || result.Status != "read" ||
				len(result.Components) != tc.rows-keys || ownErr != nil || len(matched) != 1 || matched[0] != "/usr/bin/bash" {
				t.Fatal("image mismatch")
			}
		})
	}
}
