package detect

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// eachLine calls fn for every line without its line ending. A line longer than
// the buffer is cut; its rest is skipped.
func eachLine(reader io.Reader, fn func(line []byte) error) error {
	buffered := bufio.NewReaderSize(reader, 64<<10)
	for {
		line, err := buffered.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if callErr := fn(line); callErr != nil {
				return callErr
			}
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = buffered.ReadSlice('\n')
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}
		if len(line) > 0 {
			if callErr := fn(bytes.TrimRight(line, "\r\n")); callErr != nil {
				return callErr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// field returns the value of "Key: value" if the line carries that key.
func field(line []byte, key string) (string, bool) {
	if len(line) <= len(key) || line[len(key)] != ':' || !bytes.HasPrefix(line, []byte(key)) {
		return "", false
	}
	return string(bytes.TrimSpace(line[len(key)+1:])), true
}
