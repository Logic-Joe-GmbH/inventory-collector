package apk

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	maxPacked   = 8 << 20
	maxExpanded = 16 << 20
	maxRatio    = 40
	maxArchives = 16
)

var (
	indexName   = regexp.MustCompile(`^APKINDEX\.[a-zA-Z0-9_-]{1,64}\.tar\.gz$`)
	description = regexp.MustCompile(`^v([0-9]{1,3}\.[0-9]{1,3})(\.[0-9]+)?(-[a-zA-Z0-9.-]+)?$`)
)

// Repository URLs and cache identifiers stay local. The filename alone
// cannot associate an index with one of several configured pockets.
func pockets(in contract.Input, distro string) (string, bool) {
	data, err := text(in, repositories)
	if err != nil || distro == "" {
		return "", false
	}
	var pocket string
	count := 0
	for line := range strings.SplitSeq(data, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSuffix(strings.TrimSpace(line), "/")
		if line == "" {
			continue
		}
		count++
		if count > 128 || len(line) > 2048 || strings.ContainsAny(line, " \t?#") ||
			!(strings.HasPrefix(line, "https://") || strings.HasPrefix(line, "http://")) {
			return "", false
		}
		switch {
		case strings.HasSuffix(line, "/v"+distro+"/main"):
			pocket = "main"
		case strings.HasSuffix(line, "/v"+distro+"/community"):
			pocket = "community"
		default:
			return "", false
		}
	}
	if count != 1 {
		pocket = ""
	}
	return pocket, count > 0
}

func matchIndexes(in contract.Input, db *installed, distro string) (string, bool, int, bool) {
	names, err := in.Files.ReadDir(cache)
	if errors.Is(err, contract.ErrNotExist) {
		return "", false, 0, false
	}
	if err != nil {
		return "", true, 1, errors.Is(err, contract.ErrTooLarge)
	}
	pocket, known := pockets(in, distro)
	count, skipped, limited := 0, 0, false
	for _, name := range names {
		if !strings.HasPrefix(name, "APKINDEX.") {
			continue
		}
		count++
		if count > maxArchives || !in.Budget.Active() {
			skipped++
			limited = true
			continue
		}
		if !indexName.MatchString(name) {
			skipped++
			continue
		}
		file := cache + "/" + name
		status := "invalid"
		err := in.Files.WithFile(file, contract.Limits{Read: maxPacked + 1, Memory: maxPacked + maxExpanded + 2<<20}, func(f contract.File) error {
			if f.Resolved() != file {
				return nil
			}
			raw, err := contract.ReadAll(f, maxPacked)
			if err != nil {
				return err
			}
			status = unpack(in, db, raw, distro)
			return nil
		})
		if err != nil || status != "read" {
			skipped++
			limited = limited || status == "truncated" || errors.Is(err, contract.ErrTooLarge) || errors.Is(err, contract.ErrBudget)
		}
	}
	if count > 0 && !known {
		skipped++
	}
	if count != 1 {
		pocket = ""
	}
	return pocket, count != 0, skipped, limited
}

// Signed APK indexes concatenate the gzip member containing the signature
// and the member containing the actual index. The signature tar segment may
// omit its end blocks. Require a complete data member, including CRC and
// terminal tar blocks. No trust is inferred from the signature.
func unpack(in contract.Input, db *installed, raw []byte, distro string) string {
	if len(raw) == 0 || len(raw) > maxPacked {
		return "invalid"
	}
	r := bytes.NewReader(raw)
	buf := make([]byte, min(maxExpanded, len(raw)*maxRatio)+1)
	var index []byte
	var desc string
	total, entries := 0, 0
	for member := 0; r.Len() > 0; member++ {
		if member >= 2 || !in.Budget.Active() {
			return "truncated"
		}
		gz, err := gzip.NewReader(r)
		if err != nil {
			return "invalid"
		}
		gz.Multistream(false)
		n := 0
		for total+n < len(buf) && in.Budget.Active() {
			var got int
			got, err = gz.Read(buf[total+n:])
			n += got
			if err != nil || got == 0 {
				break
			}
		}
		closeErr := gz.Close()
		if total+n == len(buf) || !in.Budget.Active() {
			return "truncated"
		}
		if err != io.EOF || closeErr != nil || n == 0 || n%512 != 0 {
			return "invalid"
		}
		data := buf[total : total+n]
		total += n
		signature := r.Len() > 0
		ended, seen := false, false
		var global, local pax
		pending := false
		for len(data) > 0 {
			if data[0] == 0 {
				if len(data) < 1024 || len(bytes.Trim(data, "\x00")) != 0 {
					return "invalid"
				}
				ended = true
				break
			}
			entries++
			if entries > 8 {
				return "truncated"
			}
			name, size, regular, ok := tarHeader(data[:512])
			kind := data[156]
			if kind != 'x' && kind != 'g' {
				name, size = global.apply(name, size)
				name, size = local.apply(name, size)
				local, pending = pax{}, false
			}
			if !ok || size > len(data)-512 {
				return "invalid"
			}
			end := 512 + size
			padded := (end + 511) &^ 511
			if len(bytes.Trim(data[end:padded], "\x00")) != 0 {
				return "invalid"
			}
			value := data[512:end]
			data = data[padded:]
			if kind == 'x' || kind == 'g' {
				if size > 64<<10 {
					return "truncated"
				}
				var fields pax
				if !fields.parse(value) {
					return "invalid"
				}
				if kind == 'g' {
					if fields.path != "" {
						global.path = fields.path
					}
					if fields.hasSize {
						global.size, global.hasSize = fields.size, true
					}
				} else {
					if pending {
						return "invalid"
					}
					local, pending = fields, true
				}
				continue
			}
			if !regular {
				continue
			}
			if size == 0 || strings.Contains(name, "/") {
				return "invalid"
			}
			switch {
			case signature && strings.HasPrefix(name, ".SIGN.") && len(value) <= 8192:
			case !signature && name == "DESCRIPTION" && desc == "" && len(value) <= 256:
				desc = strings.TrimSuffix(string(value), "\n")
			case !signature && name == "APKINDEX" && index == nil:
				index = value
			default:
				return "invalid"
			}
			seen = true
		}
		if pending || !seen || !signature && !ended {
			return "invalid"
		}
	}
	m := description.FindStringSubmatch(desc)
	if index == nil || m == nil || m[1] != distro {
		return "invalid"
	}
	return indexRecords(in, index, func(row record) string {
		if p := db.entries[row.key]; p != nil && p.version == row.version {
			if p.source != "" && row.source != p.source || p.checksum != "" && p.checksum != row.checksum {
				return "invalid"
			}
			p.exact = true
		}
		return ""
	})
}

// Only the short-name, octal subset used by APKINDEX. Never interpret
// links or extended metadata as a filesystem path or as index contents.
func tarHeader(h []byte) (string, int, bool, bool) {
	if len(h) != 512 {
		return "", 0, false, false
	}
	sum := 8 * int(' ')
	for i, b := range h {
		if i < 148 || i >= 156 {
			sum += int(b)
		}
	}
	size := octal(h[124:136])
	if sum != octal(h[148:156]) || size < 0 {
		return "", 0, false, false
	}
	if h[156] != 0 && h[156] != '0' {
		return "", size, false, true
	}
	name := bytes.TrimRight(h[:100], "\x00")
	if len(name) == 0 || bytes.IndexByte(name, 0) >= 0 || len(bytes.Trim(h[345:500], "\x00")) != 0 {
		return "", 0, false, false
	}
	return string(name), size, true, true
}

func octal(field []byte) int {
	digits := bytes.TrimRight(bytes.TrimLeft(field, " "), " \x00")
	if len(digits) == 0 {
		return -1
	}
	n := 0
	for _, b := range digits {
		if b < '0' || b > '7' || n > maxExpanded/8 {
			return -1
		}
		n = n*8 + int(b-'0')
	}
	return n
}

// Only path and size can change how a member is interpreted. Global
// attributes stay within their gzip member. Never follow a link target.
type pax struct {
	path    string
	size    int
	hasSize bool
}

func (p pax) apply(name string, size int) (string, int) {
	if p.path != "" {
		name = p.path
	}
	if p.hasSize {
		size = p.size
	}
	return name, size
}

func decimal(field []byte) int {
	if len(field) == 0 || len(field) > 9 {
		return -1
	}
	n := 0
	for _, b := range field {
		if b < '0' || b > '9' {
			return -1
		}
		n = n*10 + int(b-'0')
	}
	return n
}

func (p *pax) parse(data []byte) bool {
	for count := 0; len(data) > 0; count++ {
		i := bytes.IndexByte(data, ' ')
		if count >= 128 || i < 1 {
			return false
		}
		n := decimal(data[:i])
		if n < i+4 || n > len(data) || data[n-1] != '\n' {
			return false
		}
		key, value, ok := bytes.Cut(data[i+1:n-1], []byte("="))
		if !ok || len(key) == 0 || len(key) > 256 {
			return false
		}
		switch string(key) {
		case "path":
			if p.path != "" || len(value) == 0 || len(value) > 255 || bytes.IndexByte(value, 0) >= 0 {
				return false
			}
			p.path = string(value)
		case "size":
			if p.hasSize {
				return false
			}
			p.size, p.hasSize = decimal(value), true
			if p.size < 0 || p.size > maxExpanded {
				return false
			}
		}
		data = data[n:]
	}
	return true
}

// Community dependency lists exceed 78 KiB. Bound each line at 256 KiB
// inside the 16 MiB expansion limit. Compact unused values in place, keeping
// the field markers so records still rejects unknown tags and counts lines.
func indexRecords(in contract.Input, data []byte, visit func(record) string) string {
	out := data[:0]
	for lines := 0; len(data) != 0; lines++ {
		if lines >= 4000000 || lines%256 == 0 && !in.Budget.Active() {
			return "truncated"
		}
		line, rest, ok := bytes.Cut(data, []byte("\n"))
		if len(line) >= 256<<10 {
			return "truncated"
		}
		if !ok {
			return "invalid"
		}
		if len(line) >= 64<<10 {
			if line[1] != ':' || !strings.ContainsRune("SITULmtcDpaZMrkiqfs", rune(line[0])) {
				return "invalid"
			}
			line = line[:2]
		}
		out = append(out, line...)
		out = append(out, '\n')
		data = rest
	}
	return records(in, bytes.NewReader(out), false, nil, visit)
}
