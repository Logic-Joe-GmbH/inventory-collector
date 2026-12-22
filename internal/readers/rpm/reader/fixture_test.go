package reader

import "encoding/binary"

// Two synthetic databases with the same RPM values. Only the data needed
// by the format readers is generated. The real-image test is opt-in.
func rpm(name string, key bool) []byte {
	var index, data []byte
	put := binary.BigEndian.AppendUint32
	add := func(tag, kind, n uint32, value string) {
		if kind == 4 {
			for len(data)%4 != 0 {
				data = append(data, 0)
			}
		}
		index = put(index, tag)
		index = put(index, kind)
		index = put(index, uint32(len(data)))
		index = put(index, n)
		data = append(data, value...)
	}
	if key {
		add(1000, 6, 1, "gpg-pubkey\x00")
		add(1001, 6, 1, "1234abcd\x00")
		add(1002, 6, 1, "1234abcd\x00")
	} else {
		add(1000, 6, 1, name+"\x00")
		add(1001, 6, 1, "1.0^x\x00")
		add(1002, 6, 1, "2.el9\x00")
		add(1003, 4, 1, "\x00\x00\x00\x03")
		add(1004, 9, 1, "BAIT_SUMMARY\x00")
		add(1011, 6, 1, "BAIT_VENDOR\x00")
		add(1015, 6, 1, "BAIT_PACKAGER\x00")
		add(1022, 6, 1, "x86_64\x00")
		add(1044, 6, 1, "sample-1-2.src.rpm\x00")
		add(1116, 4, 2, "\x00\x00\x00\x00\x00\x00\x00\x01")
		add(1117, 8, 2, "demo\x00BAIT_PERSON\x00")
		add(1118, 8, 2, "/bin/\x00/home/BAIT_HOME/\x00")
		add(1047, 8, 1, "BAIT_URL\x00")
		add(1023, 6, 1, "BAIT_SCRIPT\x00")
		add(1007, 6, 1, "BAIT_ADDRESS\x00")
		add(1005, 9, 1, "BAIT_CREDENTIAL\x00")
	}
	dataStart := put(put(nil, uint32(len(index)/16)), uint32(len(data)))
	return append(append(dataStart, index...), data...)
}

func synthetic(kind string, rows ...[]byte) []byte {
	const ps = 4096
	p := make([]byte, 3*ps)
	if kind == db {
		put := binary.LittleEndian.PutUint32
		short := binary.LittleEndian.PutUint16
		put(p[12:], 0x061561)
		put(p[16:], 9)
		put(p[20:], ps)
		p[25] = 8
		put(p[32:], 2)
		for _, offset := range []int{72, 76, 96, 100} {
			put(p[offset:], 1)
		}
		put(p[88:], uint32(len(rows)))
		for i := 1; i <= 2; i++ {
			b := p[i*ps:]
			put(b[8:], uint32(i))
			short(b[22:], ps)
			b[25] = 13
		}
		b := p[ps:]
		off := ps
		for i, row := range rows {
			off -= 5
			short(b[26+i*4:], uint16(off))
			b[off] = 1
			put(b[off+1:], uint32(i+1))
			off -= len(row) + 1
			short(b[28+i*4:], uint16(off))
			b[off] = 1
			copy(b[off+1:], row)
		}
		short(b[20:], uint16(len(rows)*2))
		short(b[22:], uint16(off))
		return p
	}
	put := binary.BigEndian.PutUint32
	short := binary.BigEndian.PutUint16
	copy(p, "SQLite format 3\x00")
	short(p[16:], ps)
	copy(p[18:], []byte{2, 2, 0, 64, 32, 32})
	put(p[28:], 3)
	put(p[44:], 4)
	put(p[56:], 1)
	enc := func(n int) []byte {
		if n < 128 {
			return []byte{byte(n)}
		}
		return []byte{byte(n>>7) | 128, byte(n & 127)}
	}
	leaf := func(page []byte, start int, values [][]byte) {
		h := page[start:]
		h[0] = 13
		short(h[3:], uint16(len(values)))
		off := ps
		for i, value := range values {
			cell := append(append(enc(len(value)), byte(i+1)), value...)
			off -= len(cell)
			copy(page[off:], cell)
			short(h[8+2*i:], uint16(off))
		}
		short(h[5:], uint16(off))
	}
	const ddl = "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL)"
	row := append([]byte{7, 23, 29, 29, 1}, enc(13+2*len(ddl))...)
	row = append(row, "tablePackagesPackages\x02"+ddl...)
	leaf(p, 100, [][]byte{row})
	var values [][]byte
	for _, b := range rows {
		h := append([]byte{0, 0}, enc(12+2*len(b))...)
		h[0] = byte(len(h))
		values = append(values, append(h, b...))
	}
	leaf(p[ps:], 0, values)
	leaf(p[2*ps:], 0, nil)
	return p
}
