package reader

import (
	"bytes"
	"errors"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

type testFile struct {
	*bytes.Reader
	info fsaccess.Info
	path string
	view *testView
}

func (f testFile) Info() fsaccess.Info { return f.info }
func (f testFile) Resolved() string    { return f.path }

func (f testFile) ReadAll(limit int64) ([]byte, error) {
	if f.info.Size > limit {
		return nil, contract.ErrTooLarge
	}
	p := make([]byte, f.info.Size)
	_, err := f.ReadAt(p, 0)
	return p, err
}

func (f testFile) ReadAt(buf []byte, off int64) (int, error) {
	f.view.bytes += len(buf)
	if f.view.onRead != nil {
		f.view.onRead()
	}
	return f.Reader.ReadAt(buf, off)
}

type testView struct {
	contract.View
	data      map[string][]byte
	metadata  map[string]fsaccess.Info
	denied    string
	closeFail string
	opened    []string
	stats     []string
	onRead    func()
	bytes     int
	reserved  int64
	limits    contract.Limits
	stopped   bool
}

func newView() *testView {
	return &testView{data: make(map[string][]byte), metadata: make(map[string]fsaccess.Info)}
}

func (v *testView) put(p string, b []byte, inode uint64) {
	v.data[p] = b
	v.metadata[p] = fsaccess.Info{Size: int64(len(b)), Dev: 1, Ino: inode, Nlink: 1}
}

func (v *testView) input() contract.Input { return contract.Input{Files: v, Budget: v} }
func (v *testView) Active() bool          { return !v.stopped }
func (v *testView) Release(n int64)       { v.reserved -= n }
func (v *testView) Reserve(n int64) bool {
	v.reserved += n
	return v.reserved <= 128<<20 && v.Active()
}

func (v *testView) Stat(p string) (fsaccess.Info, error) {
	v.stats = append(v.stats, p)
	if p == v.denied {
		return fsaccess.Info{}, contract.ErrDenied
	}
	info, ok := v.metadata[p]
	if !ok {
		return fsaccess.Info{}, contract.ErrNotExist
	}
	return info, nil
}

func (v *testView) WithFile(p string, l contract.Limits, read func(contract.File) error) error {
	v.opened = append(v.opened, p)
	info, err := v.Stat(p)
	if err != nil {
		return err
	}
	v.limits = l
	if !v.Reserve(l.Memory) {
		return contract.ErrBudget
	}
	defer v.Release(l.Memory)
	err = read(testFile{bytes.NewReader(v.data[p]), info, p, v})
	if p == v.closeFail {
		return errors.New("BAIT_CLOSE")
	}
	return err
}
