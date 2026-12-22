package observe

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Linux proc prints each address as native-endian 32-bit words. Both
// supported builds are little endian. Do not retain an address in a row.
func endpoint(text string, ipv6 bool) (string, uint16, bool) {
	size := 8
	if ipv6 {
		size = 32
	}
	if len(text) != size+5 || text[size] != ':' {
		return "", 0, false
	}
	var addr [16]byte
	if _, err := hex.Decode(addr[:], []byte(text[:size])); err != nil {
		return "", 0, false
	}
	n, err := strconv.ParseUint(text[size+1:], 16, 16)
	if err != nil {
		return "", 0, false
	}
	binding := "address"
	switch {
	case addr == [16]byte{}, ipv6 && addr == [16]byte{8: 255, 9: 255}:
		binding = "any"
	case !ipv6 && addr[3] == 127:
		binding = "loopback"
	case ipv6 && addr == [16]byte{12: 1}:
		binding = "loopback"
	case ipv6 && addr[15] == 127 && bytes.Equal(addr[:12], []byte{0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0}):
		binding = "loopback"
	}
	return binding, uint16(n), true
}

func socket(line string, ipv6, udp bool) (Port, bool) {
	f := strings.Fields(line)
	if len(f) < 10 || !strings.HasSuffix(f[0], ":") || len(f[3]) != 2 {
		return Port{}, false
	}
	_, indexErr := strconv.ParseUint(strings.TrimSuffix(f[0], ":"), 10, 32)
	local, port, ok := endpoint(f[1], ipv6)
	remote, peer, valid := endpoint(f[2], ipv6)
	state, stateErr := strconv.ParseUint(f[3], 16, 8)
	uid, uidErr := strconv.ParseUint(f[7], 10, 32)
	_, inodeErr := strconv.ParseUint(f[9], 10, 64)
	if !ok || !valid || indexErr != nil || uidErr != nil || stateErr != nil || inodeErr != nil || state == 0 || state > 13 {
		return Port{}, false
	}
	if port == 0 || remote != "any" || peer != 0 || udp && state != 7 || !udp && state != 10 {
		return Port{}, true
	}
	protocol := "tcp"
	if udp {
		protocol = "udp"
	}
	return Port{Protocol: protocol, Port: port, Binding: local, Owner: owner(uid)}, true
}

type portList struct {
	coverage
	values []Port
	seen   map[Port]bool
}

func (list *portList) table(data []byte, name string, slot identity.SlotKey, meter contract.Meter) bool {
	header, body, ok := bytes.Cut(data, []byte("\n"))
	if !ok || len(header) > 1024 {
		return false
	}
	udp, ipv6 := strings.HasPrefix(name, "net/udp"), strings.HasSuffix(name, "6")
	fields := strings.Fields(string(header))
	if len(fields) < 12 || fields[0] != "sl" || fields[1] != "local_address" ||
		(fields[2] != "rem_address" && fields[2] != "remote_address") ||
		strings.Join(fields[3:12], " ") != "st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode" {
		return false
	}
	for len(body) != 0 {
		if !meter.Active() {
			list.skip(1, true)
			return true
		}
		var line []byte
		line, body, ok = bytes.Cut(body, []byte("\n"))
		if !ok {
			return false
		}
		if len(line) > 1024 {
			list.skip(1, true)
			continue
		}
		p, valid := socket(string(line), ipv6, udp)
		if !valid {
			list.skip(1, false)
			continue
		}
		p.Slot = wireSlot(slot)
		if p.Port == 0 || list.seen[p] {
			continue
		}
		if len(list.values) >= maxPorts {
			list.skip(1, true)
			continue
		}
		list.seen[p] = true
		list.values = append(list.values, p)
	}
	return true
}

func (s *Search) Ports(in contract.Input) contract.Result {
	s.out.Ports, s.results[2] = s.ports(in)
	return s.results[2]
}

func (list *portList) read(in contract.Input, pid int, slot identity.SlotKey) {
	for _, name := range []string{"net/tcp", "net/tcp6", "net/udp", "net/udp6"} {
		err := proc(in, pid, name, 8<<20, func(data []byte) bool {
			return list.table(data, name, slot, in.Budget)
		})
		if err != nil {
			list.skip(1, errors.Is(err, contract.ErrTooLarge) || errors.Is(err, contract.ErrBudget))
		}
	}
}

// PID 1 proves the host independently. A failed container proof must
// never remove these rows or turn a foreign observation into a host row.
func (s *Search) ports(in contract.Input) (*[]Port, contract.Result) {
	const work = 4 << 20
	if !in.Budget.Reserve(work) {
		return nil, failure(contract.ErrBudget)
	}
	defer in.Budget.Release(work)
	list := portList{values: []Port{}, seen: make(map[Port]bool)}
	list.Status = "read"
	host := s.locate(1)
	if host.Network == 0 || host.Slot != identity.Host || host.Departed {
		list.unknown(1)
		return nil, list.Result
	}
	list.read(in, 1, identity.Host)
	if s.locate(1) != host {
		list.unknown(1)
		return nil, list.Result
	}
	s.containerPorts(in, &list, host.Network)
	list.values = fit(list.values, 420<<10, &list.coverage, in.Budget)
	return &list.values, list.Result
}

// Compare namespaces even for deselected starts. A table shared between
// containers cannot be attributed to a service. Track each table's rows
// separately so a changed proof invalidates only the affected namespace.
func (s *Search) containerPorts(in contract.Input, list *portList, host uint64) {
	pids := make([]int, 0, len(s.Starts)+len(in.NetworkPIDs))
	pids = append(pids, s.Starts...)
	pids = append(pids, in.NetworkPIDs...)
	slices.Sort(pids)
	pids = slices.Compact(pids)
	// Bound stored proofs and table reads, not the set of possible peers.
	// A later start can share a candidate's network on either pass.
	limit := min(len(pids), readers.MaxContainers)
	if len(pids) > limit {
		list.skip(len(pids)-limit, true)
	}
	if s.Incomplete {
		list.unknown(1)
		return
	}
	proofs := make(map[int]Location)
	spaces := make(map[uint64]int)
	for i, pid := range pids {
		if !in.Budget.Active() {
			list.skip(limit, true)
			return
		}
		loc := s.locate(pid)
		if i >= limit {
			if spaces[loc.Network] > 0 {
				spaces[loc.Network]++
			}
			continue
		}
		if loc.Network != 0 {
			spaces[loc.Network]++
		}
		if pid <= 1 || loc.Network == 0 || loc.Slot == identity.Host || loc.Departed {
			list.unknown(1)
			continue
		}
		proofs[pid] = loc
	}
	type span struct {
		first, last int
		network     uint64
	}
	var spans []span
	hostRows := len(list.values)
	for _, pid := range pids[:limit] {
		loc, ok := proofs[pid]
		if !ok || loc.Network == host {
			continue
		}
		if spaces[loc.Network] > 1 {
			list.unknown(1)
			spaces[loc.Network] = 0
			continue
		}
		if spaces[loc.Network] == 0 {
			continue
		}
		if loc.Slot == "" || !slices.Contains(in.NetworkPIDs, pid) {
			list.unknown(1)
			continue
		}
		start := len(list.values)
		list.read(in, pid, loc.Slot)
		spans = append(spans, span{start, len(list.values), loc.Network})
	}
	changed := make(map[uint64]bool)
	for i, pid := range pids {
		if !in.Budget.Active() {
			list.values = list.values[:hostRows]
			list.skip(limit, true)
			return
		}
		after := s.locate(pid)
		if loc, ok := proofs[pid]; ok {
			if after == loc {
				continue
			}
			changed[loc.Network] = true
			list.unknown(1)
		}
		// An excess peer is already counted against the limit. A table
		// we lose because that peer joined it is a separate identity gap.
		if spaces[after.Network] > 0 && after.Network != host && !changed[after.Network] {
			if i >= limit {
				list.unknown(1)
			}
			changed[after.Network] = true
		}
	}
	for i := len(spans) - 1; i >= 0; i-- {
		if row := spans[i]; changed[row.network] {
			list.values = slices.Delete(list.values, row.first, row.last)
		}
	}
}
