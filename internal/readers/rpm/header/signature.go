package header

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
)

// issuer reads one definite-length OpenPGP RSA signature packet (RFC 9580
// sections 4 and 5.2). This checks framing, not hashes or authenticity.
func issuer(packet []byte, left *Limits) (string, error) {
	if len(packet) < 2 {
		return "", ErrSignature
	}
	var body []byte
	var rest []byte
	switch {
	case packet[0] == 0xc2:
		body, rest = splitPacket(packet[1:], false)
	case packet[0]&0xfc == 0x88 && packet[0]&3 != 3:
		body, rest = splitFixed(packet[1:], 1<<(packet[0]&3))
	}
	if len(rest) != 0 || len(body) == 0 {
		return "", ErrSignature
	}
	var id []byte
	switch body[0] {
	case 3:
		if len(body) < 17 || body[1] != 5 || body[2] != 0 || !rsa(body[15]) {
			return "", ErrSignature
		}
		id, rest = body[7:15], body[17:]
	case 4:
		if len(body) < 4 || body[1] != 0 || !rsa(body[2]) {
			return "", ErrSignature
		}
		rest = body[4:]
		var fingerprint []byte
		for range 2 { // hashed and unhashed subpacket areas
			area, tail := splitFixed(rest, 2)
			if area == nil {
				return "", ErrSignature
			}
			rest = tail
			for len(area) > 0 {
				if left.Steps <= 0 {
					return "", ErrSteps
				}
				left.Steps--
				sub, next := splitPacket(area, true)
				if len(sub) == 0 {
					return "", ErrSignature
				}
				area = next
				switch sub[0] & 0x7f {
				case 16:
					if len(sub) != 9 {
						return "", ErrSignature
					}
					if id != nil && !bytes.Equal(id, sub[1:]) {
						return "", ErrIssuer
					}
					id = sub[1:]
				case 33:
					if len(sub) != 22 || sub[1] != 4 {
						return "", ErrSignature
					}
					if fingerprint != nil && !bytes.Equal(fingerprint, sub[2:]) {
						return "", ErrIssuer
					}
					fingerprint = sub[2:]
				}
			}
		}
		if fingerprint != nil {
			if id != nil && !bytes.Equal(id, fingerprint[12:]) {
				return "", ErrIssuer
			}
			id = fingerprint[12:]
		}
	default:
		return "", ErrVersion
	}
	// Two hash bytes followed by exactly one canonical RSA MPI.
	if len(rest) < 5 {
		return "", ErrSignature
	}
	n := int(binary.BigEndian.Uint16(rest[2:]))
	if rest[4] == 0 || n != 8*(len(rest)-4)-bits.LeadingZeros8(rest[4]) {
		return "", ErrSignature
	}
	return hex.EncodeToString(id), nil
}

func rsa(algorithm byte) bool {
	return algorithm == 1 || algorithm == 3
}

// Subpackets extend two-byte lengths to 254. At the top level 224..254
// would start partial body lengths, which we do not accept.
func splitPacket(b []byte, sub bool) ([]byte, []byte) {
	if len(b) == 0 {
		return nil, nil
	}
	switch {
	case b[0] < 192:
		return splitFixed(b, 1)
	case b[0] == 255:
		return splitFixed(b[1:], 4)
	case len(b) < 2 || !sub && b[0] >= 224:
		return nil, nil
	}
	n := 192 + int(b[0]-192)*256 + int(b[1])
	if n > len(b)-2 {
		return nil, nil
	}
	return b[2 : 2+n], b[2+n:]
}

func splitFixed(b []byte, width int) ([]byte, []byte) {
	if len(b) < width {
		return nil, nil
	}
	var n uint32
	for _, v := range b[:width] {
		n = n<<8 | uint32(v)
	}
	b = b[width:]
	if n > uint32(len(b)) {
		return nil, nil
	}
	return b[:n], b[n:]
}
