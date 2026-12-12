//go:build linux

package detect

import (
	"syscall"
	"time"
)

// SystemUptime asks the kernel how long the host runs (sysinfo(2)), in whole
// seconds. It needs no file: the unit hides /proc but the processes
// (ProcSubset=pid).
func SystemUptime() (time.Duration, error) {
	var info syscall.Sysinfo_t
	if err := syscall.Sysinfo(&info); err != nil {
		return 0, err
	}
	return time.Duration(info.Uptime) * time.Second, nil
}
