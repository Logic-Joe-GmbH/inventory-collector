package readers

import (
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// ObserveDisks is restricted to the host resources adapter. PID 1 supplies
// the host mounts, but descriptor mount IDs belong to the private namespace:
// fsaccess also needs /proc/self/mountinfo to verify them. Neither table
// escapes fsaccess. A disk error must not invalidate independent sysinfo.
func (v *view) ObserveDisks() (fsaccess.Disks, error) {
	if v.spec.Family != "resources" || v.place.Slot != identity.Host || v.reason != "" {
		return fsaccess.Disks{}, contract.ErrDenied
	}
	l := v.lease
	policy := fsaccess.Policy{LocalOverlay: v.place.LocalOverlay}
	out, err := policy.MeteredDisks(l.Active, func(limit int) bool {
		if !l.opening() {
			return false
		}
		n := l.claim(limit)
		if n != limit {
			l.refund(n)
			return false
		}
		return true
	}, l.refund)
	if err == nil {
		v.primary = true
	}
	return out, err
}
