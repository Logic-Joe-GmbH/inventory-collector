package sqlite

import "encoding/binary"

// Synthetic SQLite 3 databases, built in memory. Pages 1–3 hold the
// catalog, Packages and sqlite_sequence. Fixtures can add a second level
// and as many overflow pages as needed for a boundary test.
const (
	pageSize = 512
	ddl      = "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL)"
)

func put16(b []byte, n int) { binary.BigEndian.PutUint16(b, uint16(n)) }
func put32(b []byte, n int) { binary.BigEndian.PutUint32(b, uint32(n)) }

func enc(n int) []byte {
	p := []byte{byte(n & 127)}
	for n >>= 7; n != 0; n >>= 7 {
		p = append([]byte{byte(n) | 128}, p...)
	}
	return p
}

func catalogRow(name, sql string, page byte) []byte {
	header := []byte{0, 23, byte(13 + 2*len(name)), byte(13 + 2*len(name)), 1}
	header = append(header, enc(13+2*len(sql))...)
	header[0] = byte(len(header))
	data := append(header, "table"+name+name...)
	return append(append(data, page), sql...)
}

func leafCell(key int, payload []byte) []byte {
	return append(append(enc(len(payload)), enc(key)...), payload...)
}

func fill(p []byte, start, right int, cells ...[]byte) {
	h := p[start:]
	h[0] = 13
	pointers := 8
	if right > 0 {
		h[0] = 5
		put32(h[8:], right)
		pointers = 12
	}
	put16(h[3:], len(cells))
	offset := len(p)
	for i, cell := range cells {
		offset -= len(cell)
		copy(p[offset:], cell)
		put16(h[pointers+2*i:], offset)
	}
	put16(h[5:], offset)
}

func empty(page int) []byte {
	db := make([]byte, 3*page)
	copy(db, "SQLite format 3\x00")
	put16(db[16:], page)
	if page == 65536 {
		put16(db[16:], 1)
	}
	copy(db[18:], []byte{2, 2, 0, 64, 32, 32})
	put32(db[24:], 1)
	put32(db[28:], 3)
	put32(db[40:], 1)
	put32(db[44:], 4)
	put32(db[56:], 1)
	put32(db[92:], 1)
	put32(db[96:], 3034001)
	fill(db[:page], 100, 0,
		leafCell(1, catalogRow("Packages", ddl, 2)),
		leafCell(2, catalogRow("sqlite_sequence", "CREATE TABLE sqlite_sequence(name,seq)", 3)))
	fill(db[page:2*page], 0, 0)
	fill(db[2*page:], 0, 0)
	return db
}

func blobRecord(blob []byte) []byte {
	header := append([]byte{0, 0}, enc(12+2*len(blob))...)
	header[0] = byte(len(header))
	return append(header, blob...)
}

func single(page, n int) []byte {
	db := empty(page)
	record := blobRecord(make([]byte, n))
	for i := len(record) - n; i < len(record); i++ {
		record[i] = byte(i + n - len(record))
	}
	cell := append(enc(len(record)), 1)
	if len(record) <= page-35 {
		cell = append(cell, record...)
	} else {
		// Choose the shortest overflow chain leaving at least the minimum
		// local portion. If that would not fit, add a partial last page.
		minimum := 32*(page-12)/255 - 23
		full := (len(record) - minimum) / (page - 4)
		keep := len(record) - full*(page-4)
		if keep > page-35 {
			keep = minimum
		}
		cell = append(cell, record[:keep]...)
		cell = append(cell, 0, 0, 0, 4)
		tail := record[keep:]
		count := (len(tail) + page - 5) / (page - 4)
		db = append(db, make([]byte, count*page)...)
		for i := range count {
			p := db[(3+i)*page : (4+i)*page]
			if i+1 < count {
				put32(p, 5+i)
			}
			tail = tail[copy(p[4:], tail):]
		}
		put32(db[28:], 3+count)
	}
	fill(db[page:2*page], 0, 0, cell)
	return db
}

func branch() []byte {
	db := append(empty(pageSize), make([]byte, 2*pageSize)...)
	put32(db[28:], 5)
	fill(db[pageSize:2*pageSize], 0, 5, []byte{0, 0, 0, 4, 1})
	fill(db[3*pageSize:4*pageSize], 0, 0, leafCell(1, blobRecord([]byte("one"))))
	fill(db[4*pageSize:], 0, 0, leafCell(129, blobRecord([]byte("two"))))
	return db
}
