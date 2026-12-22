package readers

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	MaxDuration   = 8 * time.Minute
	MaxBytes      = 1 << 30
	MaxChecksums  = 256 << 20
	MaxContainers = 200
	MaxWorking    = 128 << 20
	MaxInventory  = 16 << 20
)

// Usage is handed to the second process together with the original start.
// Working reservations belong to a process and are never carried over.
type Usage struct {
	Started    time.Time
	Bytes      int64
	Checksums  int64
	Containers int
	Opens      int64
}

func (b *Budget) ChecksumRemaining() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return MaxChecksums - b.usage.Checksums
}

func (l *lease) ChecksumRemaining() int64 { return l.budget.ChecksumRemaining() }

type Budget struct {
	mu        sync.Mutex
	usage     Usage
	working   int64
	discovery int64
	deadline  time.Time
}

func NewBudget() *Budget {
	start := time.Now()
	return &Budget{usage: Usage{Started: start}, deadline: start.Add(MaxDuration)}
}

func Resume(used Usage) (*Budget, error) {
	now := time.Now()
	if used.Started.IsZero() || used.Started.After(now) || used.Bytes < 0 || used.Bytes > MaxBytes ||
		used.Checksums < 0 || used.Checksums > min(used.Bytes, MaxChecksums) ||
		used.Containers < 0 || used.Containers > MaxContainers || used.Opens < 0 {
		return nil, errors.New("invalid discovery budget")
	}
	return &Budget{usage: used, deadline: now.Add(MaxDuration - now.Sub(used.Started))}, nil
}

func (b *Budget) Usage() Usage {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.usage
}

func (b *Budget) active() bool {
	return b.usage.Bytes < MaxBytes && time.Now().Before(b.deadline)
}

func (b *Budget) Active() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.active()
}

// DiscoveryOpen and DiscoveryClaim debit the same budget as reader
// leases. DiscoveryRefund returns only unused bytes of such claims.
func (b *Budget) DiscoveryOpen() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.active() && b.openLocked()
}

func (b *Budget) openLocked() bool {
	if b.usage.Opens == 1<<63-1 {
		return false
	}
	b.usage.Opens++
	return true
}

func (b *Budget) DiscoveryClaim(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.active() {
		return 0
	}
	size := b.claimLocked(n)
	b.discovery += int64(size)
	return size
}

func (b *Budget) claimLocked(n int) int {
	if n <= 0 {
		return 0
	}
	size := min(int64(n), MaxBytes-b.usage.Bytes)
	b.usage.Bytes += size
	return int(size)
}

func (b *Budget) DiscoveryRefund(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > 0 && int64(n) <= b.discovery {
		b.discovery -= int64(n)
		b.usage.Bytes -= int64(n)
	}
}

// lease expires with its reader. An in-flight read reserves its maximum
// first so that a timed out call cannot spend another reader's bytes.
type lease struct {
	budget  *Budget
	ctx     context.Context
	working int64
	stopped bool
	frozen  bool
	yield   chan chan struct{}
}

func (l *lease) active() bool {
	l.stopped = l.stopped || l.ctx.Err() != nil || !l.budget.active()
	return !l.stopped
}

func (l *lease) Active() bool {
	l.budget.mu.Lock()
	defer l.budget.mu.Unlock()
	return l.active()
}

// opening counts issued operations, including failed lookups, without
// pretending that all hosts pay the same price per mount table check.
func (l *lease) opening() bool {
	b := l.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if !l.active() || !b.openLocked() {
		l.stopped = true
		return false
	}
	return true
}

func (l *lease) Reserve(n int64) bool {
	b := l.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if !l.active() || n < 0 || n > MaxWorking-b.working {
		l.stopped = true
		return false
	}
	l.working += n
	b.working += n
	return true
}

func (l *lease) Release(n int64) {
	b := l.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if l.frozen || n < 0 || n > l.working {
		l.stopped = true
		return
	}
	l.working -= n
	b.working -= n
}

// Charge the whole checksum before the callback. A failed sub-budget
// reservation leaves the lease usable for other metadata.
func (l *lease) checksum(size int64) bool {
	b := l.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if !l.active() || size < 0 || size > MaxChecksums-b.usage.Checksums {
		return false
	}
	if size > MaxBytes-b.usage.Bytes {
		l.stopped = true
		return false
	}
	b.usage.Checksums += size
	b.usage.Bytes += size
	return true
}

func (l *lease) claim(n int) int {
	b := l.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if !l.active() {
		return 0
	}
	size := b.claimLocked(n)
	if n > 0 && size == 0 {
		l.stopped = true
	}
	return size
}

func (l *lease) refund(n int) {
	b := l.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if l.frozen {
		return
	}
	b.usage.Bytes -= int64(n)
}

// A timed out reader may still hold every byte it reserved. Even a late
// return must not make these reservations available in this process.
func (l *lease) finish(freeze bool) {
	b := l.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if freeze || l.ctx.Err() != nil {
		l.frozen, l.stopped = true, true
	}
	if !l.frozen {
		b.working -= l.working
		l.working = 0
	}
}
