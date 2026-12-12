package detect

import "strings"

// compareDebVersions orders two versions as dpkg does: epoch, upstream
// version, revision; within a part alternating runs of non-digits and digits,
// with "~" sorting before everything, even the end of the part.
func compareDebVersions(a, b string) int {
	epochA, restA := splitEpoch(a)
	epochB, restB := splitEpoch(b)
	if epochA != epochB {
		if epochA < epochB {
			return -1
		}
		return 1
	}
	upstreamA, revisionA := splitRevision(restA)
	upstreamB, revisionB := splitRevision(restB)
	if order := compareDebPart(upstreamA, upstreamB); order != 0 {
		return order
	}
	return compareDebPart(revisionA, revisionB)
}

func splitEpoch(version string) (int, string) {
	index := strings.IndexByte(version, ':')
	if index < 0 {
		return 0, version
	}
	epoch := 0
	for _, c := range version[:index] {
		if c < '0' || c > '9' || epoch > 1<<20 {
			return 0, version
		}
		epoch = epoch*10 + int(c-'0')
	}
	return epoch, version[index+1:]
}

func splitRevision(version string) (string, string) {
	if index := strings.LastIndexByte(version, '-'); index >= 0 {
		return version[:index], version[index+1:]
	}
	return version, ""
}

// debOrder is the weight of a character in a non-digit run.
func debOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c >= '0' && c <= '9':
		return 0
	case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
		return int(c)
	}
	return int(c) + 256
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func compareDebPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		// The run of non-digits; the end of a string counts as 0.
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			orderA, orderB := 0, 0
			if i < len(a) {
				orderA = debOrder(a[i])
			}
			if j < len(b) {
				orderB = debOrder(b[j])
			}
			if orderA != orderB {
				if orderA < orderB {
					return -1
				}
				return 1
			}
			i++
			j++
		}
		// The run of digits, compared as numbers.
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		first := 0
		for i < len(a) && j < len(b) && isDigit(a[i]) && isDigit(b[j]) {
			if first == 0 {
				first = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if first != 0 {
			if first < 0 {
				return -1
			}
			return 1
		}
	}
	return 0
}
