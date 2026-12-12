//go:build !linux

package detect

import (
	"errors"
	"time"
)

// SystemUptime: the collector runs on Linux only; elsewhere the start is not known.
func SystemUptime() (time.Duration, error) {
	return 0, errors.New("uptime: Linux only")
}
