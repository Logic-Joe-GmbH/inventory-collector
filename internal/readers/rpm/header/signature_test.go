package header

import (
	"bytes"
	"encoding/binary"
	"testing"
)

var (
	redHat = []byte{0x19, 0x9e, 0x2f, 0x91, 0xfd, 0x43, 0x1d, 0x51}
	fedora = []byte{0x65, 0x5a, 0x4b, 0x02, 0xf5, 0x77, 0x86, 0x1e}
)

func v3(id []byte) []byte {
	// Old packet framing, two-byte length, synthetic 2048-bit RSA MPI.
	p := append([]byte{0x89, 1, 21, 3, 5, 0, 0, 0, 0, 0}, id...)
	p = append(p, 1, 8, 0, 0, 8, 0)
	return append(p, bytes.Repeat([]byte{0xab}, 256)...)
}

func fingerprint(id []byte) []byte {
	return append(append([]byte{22, 33, 4}, make([]byte, 12)...), id...)
}

func keyID(id []byte) []byte {
	return append([]byte{9, 16}, id...)
}

func v4(hashed, unhashed []byte) []byte {
	b := []byte{4, 0, 1, 8}
	for _, area := range [][]byte{hashed, unhashed} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(area)))
		b = append(b, area...)
	}
	b = append(b, 0, 0, 8, 0)
	b = append(b, bytes.Repeat([]byte{0xab}, 256)...)
	n := len(b) - 192
	return append([]byte{0xc2, byte(192 + n/256), byte(n)}, b...)
}

func signed(packet []byte, label string) []byte {
	return basic(text(1011, label), binaryField(268, packet))
}

func TestKeyClaim(t *testing.T) {
	for _, packet := range [][]byte{
		v3(redHat), v4(fingerprint(redHat), nil), v4(nil, keyID(redHat)),
		v4(fingerprint(redHat), keyID(redHat)),
	} {
		p := parse(t, signed(packet, "Red Hat, Inc."), nil)
		if p.ClaimedKeyID != "199e2f91fd431d51" || p.OriginEvidence("rhel", "9") != "package_candidate" ||
			p.OriginEvidence("rocky", "9") != "" || p.OriginEvidence("", "") != "" {
			t.Fatal("wrong claim or excessive evidence")
		}
	}
	p := parse(t, signed(v4(fingerprint(fedora), nil), "Fedora Project"), nil)
	if p.ClaimedKeyID != "655a4b02f577861e" || p.OriginEvidence("fedora", "45") != "package_candidate" ||
		p.OriginEvidence("rhel", "9") != "" {
		t.Fatal("wrong fingerprint claim")
	}
	for _, b := range [][]byte{
		signed(v3(redHat), "Fedora Project"), signed(v3(redHat), "EPEL"),
		signed(v3([]byte("unknown!")), "Red Hat, Inc."), signed(v4(nil, nil), "Red Hat, Inc."),
		basic(text(1011, "Red Hat, Inc.")),
		basic(text(1011, "Red Hat, Inc."), binaryField(268, v3(redHat)), text(1044, "test-1-2.EPEL.src.rpm")),
	} {
		p := parse(t, b, nil)
		if p.OriginEvidence("rhel", "9") != "" || p.OriginEvidence("fedora", "45") != "" {
			t.Fatal("unproven origin")
		}
	}
}

func TestPublicRPMVendor(t *testing.T) {
	for _, label := range []string{"AlmaLinux", "Rocky", "Rocky Enterprise Software Foundation"} {
		p := parse(t, signed(v3(redHat), label), nil)
		if p.Vendor != label || p.OriginEvidence("rhel", "9") != "" {
			t.Fatal("lost public label or accepted unrelated key")
		}
	}
	for _, label := range []string{"almalinux", "AlmaLinux ", "Rocky Linux", "Rocky Enterprise Software Foundation private", "BAIT_VENDOR"} {
		if parse(t, signed(v3(redHat), label), nil).Vendor != "" {
			t.Fatal("unapproved vendor retained")
		}
	}
}

func TestSignatureFraming(t *testing.T) {
	packet := v4(fingerprint(fedora), keyID(fedora))
	for _, p := range [][]byte{packet, v3(redHat)} {
		for i := 1; i < len(p); i++ {
			parse(t, signed(p[:i], ""), ErrSignature)
		}
	}
	bad := bytes.Clone(packet)
	bad[3] = 5
	parse(t, signed(bad, ""), ErrVersion)
	bad = bytes.Clone(packet)
	bad[7] = 255
	parse(t, signed(bad, ""), ErrSignature)
	bad = bytes.Clone(packet)
	bad[len(bad)-256] = 0
	parse(t, signed(bad, ""), ErrSignature)
	for _, b := range [][]byte{
		{0x80}, {0x8b, 0}, {0xc2, 224}, {0xc2, 255, 255, 255, 255, 255},
		v4([]byte{0}, nil), v4([]byte{1, 33}, nil), v4(nil, []byte{1, 16}),
		v4([]byte{192, 1}, nil), v4(nil, []byte{255, 255, 255, 255, 255}),
	} {
		parse(t, signed(b, ""), ErrSignature)
	}
	parse(t, signed(v4(fingerprint(fedora), keyID(redHat)), ""), ErrIssuer)
	parse(t, signed(v4(fingerprint(fedora), fingerprint(redHat)), ""), ErrIssuer)
	parse(t, signed(v4(keyID(fedora), keyID(redHat)), ""), ErrIssuer)
	b := signed(packet, "")
	if err := Read(bytes.NewReader(b), int64(len(b)), &Limits{MaxSize, 1, 7}, func(Package) bool {
		t.Fatal("callback after step limit")
		return true
	}); err != ErrSteps {
		t.Fatal("subpacket not charged")
	}
}

// One public entry, with both raw blobs and mutations inside a valid header
// so the fuzzer can also reach the nested packet decoder.
func FuzzRead(f *testing.F) {
	f.Add([]byte{})
	f.Add(basic())
	f.Add(signed(v3(redHat), "Red Hat, Inc."))
	f.Add(v3(redHat))
	f.Add(v4(fingerprint(fedora), keyID(fedora)))
	f.Fuzz(func(t *testing.T, data []byte) {
		check := func(b []byte) {
			left := Limits{MaxSize, 1, 8192}
			calls := 0
			err := Read(bytes.NewReader(b), int64(len(b)), &left, func(p Package) bool {
				calls++
				if p.Name == "" || p.Arch == "" || p.EVR == "" || p.Name == "gpg-pubkey" ||
					(p.ClaimedKeyID != "" && len(p.ClaimedKeyID) != 16) {
					t.Fatal("invalid package")
				}
				return true
			})
			if (err == nil) != (calls == 1) || calls > 1 || left.Bytes < 0 || left.Steps < 0 || left.Records != 0 {
				t.Fatal("inconsistent result or budget")
			}
		}
		check(data)
		if len(data) <= maxPacket {
			check(signed(data, "Red Hat, Inc."))
		}
	})
}
