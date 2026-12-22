package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path"
	"strconv"
)

// nil means unknown, including a partial read. Keep only the home field,
// never entire passwd records. No lookup via NSS or Docker-supplied paths.
type homeSet map[string]bool

const (
	passwdBytes = 1 << 20
	passwdLines = 8192
	passwdLine  = 8192
)

func localHomes() homeSet {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return nil
	}
	defer f.Close()
	return readHomes(f)
}

func readHomes(r io.Reader) homeSet {
	input := &io.LimitedReader{R: r, N: passwdBytes + 1}
	reader := bufio.NewReaderSize(input, passwdLine+1)
	homes := make(homeSet)
	for n := 0; ; n++ {
		line, err := reader.ReadSlice('\n')
		if input.N == 0 || len(line) > passwdLine || err != nil && err != io.EOF {
			return nil
		}
		if len(line) == 0 {
			return homes
		}
		if n >= passwdLines {
			return nil
		}
		if line[0] == '\n' || line[0] == '#' {
			continue
		}
		fields := bytes.SplitN(line, []byte{':'}, 8)
		if len(fields) != 7 {
			return nil
		}
		uid, err := strconv.ParseUint(string(fields[2]), 10, 32)
		if err != nil {
			return nil
		}
		if uid >= 1000 && uid != 65534 {
			dir := path.Clean(string(fields[5]))
			if path.IsAbs(dir) && dir != "/" {
				homes[dir] = true
			}
		}
	}
}
