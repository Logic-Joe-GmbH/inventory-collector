package detect

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

func TestLivepatchHostState(t *testing.T) {
	for _, tc := range []struct {
		raw    []fsaccess.Livepatch
		err    error
		status string
		wire   string
	}{
		{nil, nil, "read", `"livepatch":[]`},
		{[]fsaccess.Livepatch{{Name: "lp_01", Enabled: true}}, nil, "read", `"livepatch":[{"name":"lp_01","enabled":true}]`},
		{nil, fsaccess.ErrTooLarge, "truncated", ""},
		{nil, errors.ErrUnsupported, "unsupported", ""},
		{[]fsaccess.Livepatch{{Name: "BAIT"}}, errors.New("BAIT"), "unreadable", ""},
	} {
		got, status := livepatchState(tc.raw, tc.err)
		data, err := json.Marshal(HostState{Livepatch: got})
		if err != nil || status != tc.status || strings.Contains(string(data), "BAIT") ||
			strings.Contains(string(data), "livepatch") != (tc.wire != "") || !strings.Contains(string(data), tc.wire) {
			t.Fatal("livepatch wire shape")
		}
	}
}
