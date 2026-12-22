package observe

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Linux amd64 and arm64 expose /proc CPU and start times in USER_HZ.
const ticks = 100

type process struct {
	comm            string
	start, cpu, rss uint64
	kernel, dead    bool
}

func parseStat(data []byte, pid int) (process, bool) {
	// comm may contain a closing parenthesis, spaces or even a newline.
	left := strconv.Itoa(pid) + " ("
	end := bytes.LastIndexByte(data, ')')
	if !bytes.HasPrefix(data, []byte(left)) || end < len(left) || end-len(left) > 255 ||
		end+2 >= len(data) || data[end+1] != ' ' {
		return process{}, false
	}
	f := strings.Fields(string(data[end+2:]))
	if len(f) < 50 || len(f[0]) != 1 || !strings.Contains("RSDZTWtXxKWPIN", f[0]) {
		return process{}, false
	}
	for _, v := range f[1:50] {
		n := strings.TrimPrefix(v, "-")
		if n == "" || len(n) > 20 || strings.Trim(n, "0123456789") != "" {
			return process{}, false
		}
	}
	flags, a := strconv.ParseUint(f[6], 10, 32)
	user, b := strconv.ParseUint(f[11], 10, 64)
	system, c := strconv.ParseUint(f[12], 10, 64)
	start, d := strconv.ParseUint(f[19], 10, 64)
	rss, e := strconv.ParseUint(f[21], 10, 64)
	if a != nil || b != nil || c != nil || d != nil || e != nil || user > maxSafe || system > maxSafe-user {
		return process{}, false
	}
	return process{string(data[len(left):end]), start, user + system, rss, flags&0x00200000 != 0, f[0] == "Z" || f[0] == "X"}, true
}

func realUID(data []byte) (uint64, bool) {
	var uid uint64
	found := false
	for line := range strings.SplitSeq(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(rest)
			if found || len(fields) != 4 {
				return 0, false
			}
			for i, v := range fields {
				n, err := strconv.ParseUint(v, 10, 32)
				if err != nil {
					return 0, false
				}
				if i == 0 {
					uid = n
				}
			}
			found = true
		}
	}
	return uid, found
}

func validMembership(data []byte) bool {
	for line := range strings.SplitSeq(string(data[:len(data)-1]), "\n") {
		hierarchy, rest, ok := strings.Cut(line, ":")
		controllers, group, sep := strings.Cut(rest, ":")
		_, err := strconv.ParseUint(hierarchy, 10, 32)
		if !ok || !sep || err != nil || (hierarchy == "0") != (controllers == "") ||
			!strings.HasPrefix(group, "/") || strings.Contains(group+"/", "/../") {
			return false
		}
	}
	return true
}

type processSource interface {
	PIDs() ([]int, error)
	System() (fsaccess.System, error)
}

func (s *Search) Processes(in contract.Input) contract.Result {
	s.out.Processes, s.results[0] = s.processes(in, s.Policy)
	return s.results[0]
}

func (s *Search) processes(in contract.Input, source processSource) (*Processes, contract.Result) {
	const work = 12 << 20
	if !in.Budget.Reserve(work) {
		return nil, failure(contract.ErrBudget)
	}
	defer in.Budget.Release(work)
	sys, err := source.System()
	if err != nil || sys.PageSize == 0 || sys.Uptime < 0 || sys.Uptime > sys.SampledUnix {
		return nil, failure(err)
	}
	ids, err := source.PIDs()
	var c coverage
	c.Status = "read"
	var extra *fsaccess.Truncated
	if errors.As(err, &extra) {
		c.skip(max(1, extra.Count), true)
	} else if err != nil || len(ids) == 0 {
		return nil, failure(err)
	}
	out := &Processes{Groups: []Group{}}
	type key struct {
		slot  identity.SlotKey
		name  identity.LocalKey
		owner string
	}
	groups := make(map[key]int)
	type totals struct{ cpu, start uint64 }
	sums := make([]totals, 0, maxGroups)
	// PIDs absent from the earlier container snapshot may have appeared
	// since. Recheck unresolved entries against live proc, never the cached
	// container listing. Only confirmed departures disappear without a gap.
	var unresolved []int
	last := 0
	for i, pid := range ids {
		if !in.Budget.Active() {
			c.skip(len(ids)-i, true)
			break
		}
		if pid <= last {
			c.unknown(1)
			continue
		}
		last = pid
		loc := s.locate(pid)
		if loc.Departed {
			continue
		}
		if loc.Slot == "" {
			unresolved = append(unresolved, pid)
			continue
		}
		var p process
		var uid uint64
		err := proc(in, pid, "stat", 8192, func(data []byte) bool {
			var ok bool
			p, ok = parseStat(data, pid)
			return ok
		})
		if errors.Is(err, contract.ErrNotExist) || p.dead {
			continue
		}
		if err == nil && !p.kernel {
			err = proc(in, pid, "status", 65536, func(data []byte) bool {
				var ok bool
				uid, ok = realUID(data)
				return ok
			})
		}
		if err == nil {
			err = proc(in, pid, "cgroup", 8192, validMembership)
		}
		after := s.locate(pid)
		if after.Departed || errors.Is(err, contract.ErrNotExist) {
			continue
		}
		if err != nil {
			c.skip(1, errors.Is(err, contract.ErrTooLarge) || errors.Is(err, contract.ErrBudget))
			continue
		}
		if p.start != loc.Start || after != loc || p.start/ticks > uint64(sys.Uptime) {
			unresolved = append(unresolved, pid)
			continue
		}
		if p.kernel {
			out.KernelThreads++
			continue
		}
		name, err := in.Names.Local(identity.Process, loc.Slot, p.comm, identity.Unknown)
		if err != nil && len(p.comm) <= 64 {
			// Non-printable comm is still an identity, never a label. A
			// prefix longer than TASK_COMM_LEN separates it from real comm.
			name, err = in.Names.Local(identity.Process, loc.Slot, "nonprinting-comm:"+hex.EncodeToString([]byte(p.comm)), identity.Unknown)
		}
		if err != nil || p.rss > maxSafe/sys.PageSize {
			c.skip(1, false)
			continue
		}
		k := key{loc.Slot, name.Key, owner(uid)}
		index, exists := groups[k]
		if !exists {
			if len(groups) >= maxGroups {
				c.skip(1, true)
				continue
			}
			index = len(groups)
			groups[k] = index
			if name.Label != "" {
				name.Key = ""
			}
			out.Groups = append(out.Groups, Group{Name: name.Label, Key: name.Key, Owner: k.owner, Slot: wireSlot(loc.Slot)})
			sums = append(sums, totals{start: p.start})
		}
		g, sum := &out.Groups[index], &sums[index]
		if g.RSS > maxSafe-p.rss*sys.PageSize || sum.cpu > maxSafe-p.cpu {
			c.skip(1, false)
			continue
		}
		g.Count++
		g.RSS += p.rss * sys.PageSize
		sum.cpu += p.cpu
		sum.start = min(sum.start, p.start)
	}
	for i, pid := range unresolved {
		if !in.Budget.Active() {
			c.skip(len(unresolved)-i, true)
			break
		}
		var p process
		err := proc(in, pid, "stat", 8192, func(data []byte) bool {
			var ok bool
			p, ok = parseStat(data, pid)
			return ok
		})
		switch {
		case errors.Is(err, contract.ErrNotExist), p.dead:
		case errors.Is(err, contract.ErrBudget), errors.Is(err, contract.ErrTooLarge):
			c.skip(1, true)
		case err == nil && p.kernel:
			out.KernelThreads++
		default:
			c.unknown(1)
		}
	}
	for i, sum := range sums {
		out.Groups[i].CPU = float64(sum.cpu) / ticks
		start := sys.SampledUnix - sys.Uptime + int64(sum.start/ticks)
		out.Groups[i].OldestStart = time.Unix(start, 0).UTC().Truncate(time.Minute).Format(time.RFC3339)
	}
	out.Groups = fit(out.Groups, 440<<10, &c, in.Budget)
	return out, c.Result
}
