package header

import (
	"bytes"
	"encoding/binary"
	"path"
)

// Questions indexes only the requested spellings (including any /usr
// aliases proven by the registry). No path from the RPM is retained.
type Questions map[string]map[string]string

func NewQuestions(paths []string) Questions {
	q := make(Questions)
	for _, p := range paths {
		dir, base := path.Split(p)
		if q[dir] == nil {
			q[dir] = make(map[string]string)
		}
		q[dir][base] = p
	}
	return q
}

type fileList struct {
	dirs, bases, indexes []byte
	dirCount, fileCount  uint32
}

// Owned operates on a blob already accepted by Read. It rechecks the
// envelope before taking any slices. On failure discard all matches.
func (q Questions) Owned(blob []byte, found map[string]bool, active func() bool) error {
	if len(blob) < 8 || len(blob) > MaxSize || found == nil || active == nil {
		return ErrArguments
	}
	n := binary.BigEndian.Uint32(blob)
	length := binary.BigEndian.Uint32(blob[4:])
	if n == 0 || n > maxEntries || 8+16*uint64(n)+uint64(length) != uint64(len(blob)) {
		return ErrLength
	}
	start := 8 + 16*n
	idx, err := checkIndex(blob[8:start], length)
	if err != nil {
		return err
	}
	list, err := files(idx, blob[start:])
	if err != nil || list.fileCount == 0 {
		return err
	}
	// Store references to requested basenames only for matching DIRNAMES.
	matched := make(map[uint32]map[string]string)
	for i := range list.dirCount {
		if !active() {
			return ErrStopped
		}
		dir, tail, ok := bytes.Cut(list.dirs, []byte{0})
		if !ok || len(dir) == 0 || len(dir) > 4096 || dir[0] != '/' || dir[len(dir)-1] != '/' {
			return ErrString
		}
		if len(dir) > 1 && path.Clean(string(dir))+"/" != string(dir) {
			return ErrString
		}
		if names := q[string(dir)]; names != nil {
			matched[i] = names
		}
		list.dirs = tail
	}
	for i := range list.fileCount {
		if !active() {
			return ErrStopped
		}
		dir := binary.BigEndian.Uint32(list.indexes[4*i:])
		if dir >= list.dirCount {
			return ErrOffset
		}
		base, tail, ok := bytes.Cut(list.bases, []byte{0})
		if !ok || len(base) > 255 || bytes.IndexByte(base, '/') >= 0 ||
			string(base) == "." || string(base) == ".." {
			return ErrString
		}
		if p := matched[dir][string(base)]; p != "" {
			found[p] = true
		}
		list.bases = tail
	}
	// Up to seven zero bytes of alignment before the next value.
	for _, padding := range [][]byte{list.bases, list.dirs, list.indexes[4*list.fileCount:]} {
		if len(padding) > 7 || len(bytes.Trim(padding, "\x00")) != 0 {
			return ErrCount
		}
	}
	return nil
}

func files(idx []entry, data []byte) (fileList, error) {
	var list fileList
	var indexes uint32
	var fileMetadata bool
	for i, e := range idx {
		end := uint32(len(data))
		if i+1 < len(idx) {
			end = idx[i+1].offset
		}
		span := data[e.offset:end]
		switch e.tag {
		case 1028, 1029, 1030, 1034, 1035, 1037: // Parallel per-file arrays.
			fileMetadata = true
		case 1027: // Legacy OLDFILENAMES cannot prove a negative answer.
			return fileList{}, ErrFormat
		case 1116:
			if e.kind != 4 || list.indexes != nil {
				return fileList{}, ErrType
			}
			list.indexes, indexes = span, e.count
		case 1117:
			if e.kind != 8 || list.bases != nil {
				return fileList{}, ErrType
			}
			list.bases, list.fileCount = span, e.count
		case 1118:
			if e.kind != 8 || list.dirs != nil {
				return fileList{}, ErrType
			}
			list.dirs, list.dirCount = span, e.count
		}
	}
	if (fileMetadata && indexes == 0) || indexes != list.fileCount || (list.dirCount == 0) != (indexes == 0) ||
		list.dirCount > 65536 || list.fileCount > 1_000_000 {
		return fileList{}, ErrCount
	}
	return list, nil
}
