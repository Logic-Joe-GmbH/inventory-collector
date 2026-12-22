//go:build !linux

package fsaccess

import "errors"

type Livepatch struct {
	Name    string
	Enabled bool
}

func ReadLivepatch() ([]Livepatch, error) { return nil, errors.ErrUnsupported }
