package observe

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

func row(local, peer, state string, uid int) string {
	return fmt.Sprintf("  0: %s %s %s 00000000:00000000 00:00000000 00000000 %d 0 123456789 BAIT\n", local, peer, state, uid)
}

func TestIPv6UDPAndBait(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		s, in, f := setup(t, hidden)
		f.read = func(_ int, name string) string {
			zero := "00000000:0000"
			v6 := strings.Repeat("0", 32) + ":0000"
			switch name {
			case "net/tcp":
				return header + row("0100007F:01BB", zero, "0A", 0) +
					row("04030201:0050", "0100007F:5EED", "01", 12001)
			case "net/tcp6":
				return strings.Replace(header, "rem_address", "remote_address", 1) +
					row("00000000000000000000000001000000:01BB", v6, "0A", 0) +
					row("0000000000000000FFFF00000100007F:01BB", v6, "0A", 0) +
					row("0000000000000000FFFF000000000000:0050", v6, "0A", 999) +
					row("00000000000000000000000000000000:0050", v6, "0A", 999)
			case "net/udp":
				return header + row("04030201:0035", zero, "07", 1000) +
					row("04030201:1234", "0100007F:5EED", "07", 12001) +
					row("04030201:0000", zero, "07", 0) + row("04030201:0035", zero, "01", 0)
			default:
				return header + row("00000000000000000000000002000000:0035", v6, "07", 12001)
			}
		}
		v, r := s.ports(in)
		if r.Status != "read" || len(*v) != 3 {
			t.Fatal(r, v)
		}
		want := `[{"protocol":"tcp","port":443,"binding":"loopback","owner":"root"},{"protocol":"tcp","port":80,"binding":"any","owner":"system:999"},{"protocol":"udp","port":53,"binding":"address","owner":"person"}]`
		if got := clean(t, v); got != want {
			t.Fatal(got)
		}
	}
}

func TestNetworkProof(t *testing.T) {
	for _, mode := range []string{"host", "unknown", "changed", "off", "separate", "incomplete", "misreported", "overlimit"} {
		s, in, f := setup(t, false)
		s.Incomplete = mode == "incomplete"
		s.Containers = mode != "off"
		s.Starts = []int{9}
		if s.Containers {
			in.NetworkPIDs = []int{9}
		}
		if mode == "overlimit" {
			for pid := 10; pid < 210; pid++ {
				s.Starts = append(s.Starts, pid)
			}
		}
		s.Lookup = func(pid int) Location {
			if pid == 1 {
				return Location{Slot: identity.Host, Start: 100, Network: 1}
			}
			loc := Location{Slot: identity.SlotKey(strings.Repeat("a", 64)), Start: 100, Network: 2}
			switch mode {
			case "host":
				loc.Network = 1
			case "misreported":
				loc.Slot = identity.Host
			case "overlimit":
				loc.Network = 1
			case "unknown":
				loc.Network = 0
			case "changed":
				if len(f.visited) > 4 {
					loc.Start++
				}
			}
			return loc
		}
		f.read = func(pid int, name string) string {
			if name == "net/tcp" {
				return header + row("0100007F:01BB", "00000000:0000", "0A", 0)
			}
			return header
		}
		v, r := s.ports(in)
		if mode == "host" {
			if r.Status != "read" || len(*v) != 1 || (*v)[0].Slot != "" || len(f.visited) != 4 {
				t.Fatal(mode, r)
			}
			continue
		}
		if mode == "separate" {
			if r.Status != "read" || len(*v) != 2 || (*v)[1].Slot == "" {
				t.Fatal(mode, r)
			}
			continue
		}
		status, reason := "partial", "identity_unknown"
		if mode == "overlimit" {
			status, reason = "truncated", ""
		}
		if r.Status != status || r.Reason != reason || r.Skipped != 1 {
			t.Fatal(mode, r)
		}
		if v == nil || len(*v) != 1 || (*v)[0].Slot != "" || mode != "changed" && len(f.visited) != 4 {
			t.Fatal(mode, "lost host or unsafe assignment")
		}
	}
}

func TestNetworkSharedAndHost(t *testing.T) {
	s, in, f := setup(t, false)
	s.Containers = true
	s.Starts = []int{9, 10, 11}
	in.NetworkPIDs = []int{9, 10, 11}
	s.Lookup = func(pid int) Location {
		if pid == 1 {
			return Location{Slot: identity.Host, Start: 100, Network: 123456789}
		}
		net := uint64(77)
		if pid == 11 {
			net = 123456789
		}
		return Location{Slot: identity.SlotKey(fmt.Sprintf("%064x", pid)), Start: 100, Network: net}
	}
	f.read = func(pid int, name string) string {
		if pid != 1 {
			t.Fatal("duplicate or shared network read")
		}
		if name == "net/tcp" {
			return header + row("0100007F:01BB", "00000000:0000", "0A", 0)
		}
		return header
	}
	v, r := s.ports(in)
	if r.Status != "partial" || r.Reason != "identity_unknown" || r.Skipped != 1 ||
		len(f.visited) != 4 || len(*v) != 1 || (*v)[0].Slot != "" {
		t.Fatal("wrong network attribution", r)
	}
	clean(t, v)
}

func TestPortLimit(t *testing.T) {
	s, in, f := setup(t, false)
	f.read = func(pid int, name string) string {
		if name != "net/tcp" {
			return header
		}
		var b strings.Builder
		b.WriteString(header)
		for i := 1; i <= 4097; i++ {
			b.WriteString(row(fmt.Sprintf("0100007F:%04X", i), "00000000:0000", "0A", 0))
		}
		return b.String()
	}
	v, r := s.ports(in)
	if r.Status != "truncated" || r.Skipped != 1 || len(*v) != 4096 {
		t.Fatal(r)
	}
}

func TestContainerPortGapIsLocal(t *testing.T) {
	s, in, f := setup(t, false)
	s.Containers, s.Starts, in.NetworkPIDs = true, []int{2, 3}, []int{3}
	s.Lookup = func(pid int) Location {
		switch pid {
		case 1:
			return Location{Slot: identity.Host, Network: 1}
		case 3:
			return Location{Slot: identity.SlotKey(strings.Repeat("a", 64)), Network: 3}
		}
		return Location{}
	}
	f.read = func(pid int, name string) string {
		if pid == 2 {
			t.Fatal("unproven network")
		}
		if name == "net/tcp" {
			return header + row("0100007F:01BB", "00000000:0000", "0A", 0)
		}
		return header
	}
	v, r := s.ports(in)
	if r.Status != "partial" || r.Skipped != 1 || len(*v) != 2 || (*v)[0].Slot != "" || (*v)[1].Slot == "" {
		t.Fatal(v, r)
	}
}

func TestNetworkPeerBeyondReadLimit(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		for _, tc := range []struct {
			name          string
			before, after uint64
		}{
			{"shared", 2, 2}, {"joins", 202, 2}, {"leaves", 2, 202},
			{"unknown-joins", 0, 2}, {"distinct", 202, 202},
		} {
			t.Run(fmt.Sprintf("%s/reverse=%t", tc.name, reverse), func(t *testing.T) {
				s, in, f := setup(t, false)
				s.Containers = true
				for pid := 2; pid <= 202; pid++ {
					s.Starts = append(s.Starts, pid)
				}
				if reverse {
					slices.Reverse(s.Starts)
				}
				in.NetworkPIDs = slices.Clone(s.Starts)
				calls := map[int]int{}
				s.Lookup = func(pid int) Location {
					calls[pid]++
					if pid == 1 {
						return Location{Slot: identity.Host, Network: 1}
					}
					net := uint64(pid)
					if pid == 202 {
						net = tc.before
						if calls[pid] == 2 {
							net = tc.after
						}
					}
					return Location{Slot: identity.SlotKey(fmt.Sprintf("%064x", pid)), Network: net}
				}
				tables := map[int]bool{}
				f.read = func(pid int, name string) string {
					if pid == 202 || pid == 2 && tc.before == 2 {
						t.Fatal("read an excess or already shared namespace", pid)
					}
					tables[pid] = true
					if name == "net/tcp" {
						return header + row(fmt.Sprintf("0100007F:%04X", pid), "00000000:0000", "0A", 0)
					}
					return header
				}
				got, result := s.ports(in)
				skipped, reason := 2, "identity_unknown"
				if tc.name == "distinct" {
					skipped, reason = 1, ""
				}
				if got == nil || result.Status != "truncated" || result.Reason != reason ||
					result.Skipped != skipped || len(tables) > 201 {
					t.Fatal("lost gap or exceeded limit", result, len(tables))
				}
				for _, pid := range s.Starts {
					if calls[pid] != 2 {
						t.Fatal("incomplete peer comparison", pid, calls[pid])
					}
				}
				want := 200 // Host and 199 independent containers.
				if tc.name == "distinct" {
					want++
				}
				if len(*got) != want || (*got)[0].Port != 1 || (*got)[0].Slot != "" {
					t.Fatal("lost host or independent network", len(*got))
				}
				for _, p := range (*got)[1:] {
					if p.Port == 202 || p.Port == 2 && tc.name != "distinct" ||
						p.Slot != identity.SlotKey(fmt.Sprintf("%064x", p.Port)) {
						t.Fatal("foreign port", p.Port)
					}
				}
			})
		}
	}
}
