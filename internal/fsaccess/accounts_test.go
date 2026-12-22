package fsaccess

import (
	"strings"
	"testing"
)

func TestOnlyHomePathsAndFixedIDs(t *testing.T) {
	var a Accounts
	if !a.parse("passwd", `inventory-discovery:x:50:51:A:/:/bin/false
inventory-collector-containers:x:53:52:A:/:/bin/false
private:x:1000:52:private:/srv/hidden:/bin/false
bad:x:1001:52:A:/:/bin/false
bad:x:1001:52:A::/bin/false
bad:x:1001:52:A:relative:/bin/false
skip:x:65534:52:A:/omit:/bin/false
`) || !a.parse("group", "inventory-discovery-read:x:51:\ninventory-container-read:x:52:\n") || a.UID != 50 || a.GID != 51 || a.ListUID != 53 || a.ListGID != 52 || a.Skipped != 3 || len(a.Homes) != 1 || a.Homes[0] != "/srv/hidden" {
		t.Fatal(a)
	}
	for _, bad := range []string{"", strings.Repeat("#", 8193), strings.Repeat("#\n", 8193), strings.Repeat("#", 1<<20+1), "x:x:bad:1::/:", "x:x:1"} {
		if a.parse("passwd", bad) {
			t.Fatal(len(bad))
		}
	}
	for _, p := range []string{"/etc/passwd", "/etc/group"} {
		if permitted(p, false) {
			t.Fatal(p)
		}
	}
}

func TestExploratoryMetadataDoesNotOpenFiles(t *testing.T) {
	opened := false
	r, err := NewHost(Policy{
		LocalOverlay: func(m Mount) bool { return m.Point == "/" },
		Allow:        func(p string) bool { return p == "/usr/bin/env" },
		Trace: func(operation, p string) {
			if operation == "open" && p == "/usr/bin/env" {
				opened = true
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := r.DiscoveryMetadata("/usr/bin/env")
	if r.Close() != nil || err != nil || !st.Mode.IsRegular() || opened {
		t.Fatal(err, opened)
	}
}

func TestContainerPasswdRequiresProof(t *testing.T) {
	for _, r := range []*Root{{}, {snapshot: snapshot{pid: 42}}, {snapshot: snapshot{pid: 42}, provedContainer: true}} {
		if b, err := r.ContainerPasswd(); err != ErrDenied || b != nil {
			t.Fatal("unproved, host or closed")
		}
	}
	r, err := NewHost(testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if b, err := r.ContainerPasswd(); err != ErrDenied || b != nil {
		t.Fatal("host")
	}
	if b, err := r.accountFile("shadow"); err != ErrDenied || b != nil {
		t.Fatal("foreign file")
	}
}
