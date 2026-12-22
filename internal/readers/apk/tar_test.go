package apk

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIndexHeader(t *testing.T) {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, h := range []*tar.Header{
		{Name: "APKINDEX", Typeflag: tar.TypeSymlink, Linkname: "BAIT"},
		{Name: "DESCRIPTION", Size: 7},
		{Name: "APKINDEX", Size: int64(len(metadata) + 1)},
	} {
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size != 0 {
			data := "v3.25.0"
			if h.Name == "APKINDEX" {
				data = metadata + "\n"
			}
			if _, err := w.Write([]byte(data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if w.Close() != nil {
		t.Fatal("close")
	}
	compareTar(t, buf.Bytes())
	_, in := newFixture(t, false)
	for i, want := range []string{"read", "invalid"} {
		var compressed bytes.Buffer
		gz := gzip.NewWriter(&compressed)
		if _, err := gz.Write(buf.Bytes()); err != nil || gz.Close() != nil {
			t.Fatal("gzip")
		}
		if got := unpack(in, &installed{}, compressed.Bytes(), "3.25"); got != want {
			t.Fatalf("case %d: %s", i, got)
		}
		buf.Bytes()[512+101] ^= 1 // change mode without changing the checksum
	}
	for _, bad := range []string{"", " ", "88", "-1", "12\x003", "777777777777"} {
		if octal([]byte(bad)) >= 0 {
			t.Fatal("accepted invalid size")
		}
	}
}

func TestCommunityIndexOrigin(t *testing.T) {
	var deps strings.Builder
	deps.WriteString("D:libsample")
	for i := 0; deps.Len() < 78000; i++ {
		deps.WriteString(" libsample-" + strconv.Itoa(i) + ">=1.0")
	}
	for _, tc := range []struct {
		name, line string
		paxPath    bool
	}{
		{"normal", "D:libsample", false},
		{"long", deps.String(), false},
		{"path", "D:libsample", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The match follows the dependency list. Stopping at the long
			// line must not silently lose provenance for later packages.
			index := "P:sample-meta\nV:1.0-r0\nA:noarch\n" + tc.line + "\n\n" + metadata + "\n"
			v, in := newFixture(t, false)
			v.files[repositories] = []byte("https://mirror.invalid/v3.25/community\n")
			v.files[indexPath] = append(paxSignature(t, tc.paxPath),
				member(t, "DESCRIPTION", "v3.25.1-9-g123abc\n", "APKINDEX", index)...)
			got := Slot().Read(in)
			if got.Status != "read" || got.Skipped != 0 || len(got.Components) != 1 {
				t.Fatalf("status=%s skipped=%d packages=%d", got.Status, got.Skipped, len(got.Components))
			}
			c := got.Components[0]
			if c.Name != "example" || c.Version != "2.1-r1" || prop(c, "package-origin") != "distro" ||
				prop(c, "origin-evidence") != "exact_version" || prop(c, "origin-repository") != "community" {
				t.Fatal("missing exact community origin")
			}
		})
	}
}

func paxSignature(t *testing.T, override bool) []byte {
	t.Helper()
	const name = ".SIGN.RSA.sample.rsa.pub"
	stamp := time.Unix(1700000000, 123456789)
	h := &tar.Header{Name: name, Format: tar.FormatPAX, ModTime: stamp, Mode: 0644, Size: 4}
	if override {
		// Alpine uses timestamps only. Exercise path separately: tar.Writer
		// reserves "path", so replace an equal-length key in the PAX body.
		h.Name = "placeholder"
		h.PAXRecords = map[string]string{"test": name}
	}
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	if err := w.WriteHeader(h); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("BAIT")); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil { // signature segment has no tar end blocks
		t.Fatal(err)
	}
	data := buf.Bytes()
	if override {
		data = bytes.Replace(data, []byte(" test="), []byte(" path="), 1)
	}
	entry, err := tar.NewReader(bytes.NewReader(data)).Next()
	if err != nil || data[156] != tar.TypeXHeader || entry.Name != name || !entry.ModTime.Equal(stamp) {
		t.Fatal("invalid PAX signature fixture")
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(data); err != nil || gz.Close() != nil {
		t.Fatal("gzip")
	}
	return compressed.Bytes()
}

func compareTar(t *testing.T, data []byte) {
	t.Helper()
	r := tar.NewReader(bytes.NewReader(data))
	for len(data) >= 512 && data[0] != 0 {
		name, size, regular, ok := tarHeader(data[:512])
		if !ok {
			t.Fatal("invalid header")
		}
		if regular {
			// The standard library consumes PAX extensions internally.
			// Compare only the regular entries delivered to the caller.
			h, err := r.Next()
			for err == nil && h.Typeflag != tar.TypeReg {
				h, err = r.Next()
			}
			if err != nil || int64(size) != h.Size || name != h.Name {
				t.Fatal("regular header mismatch")
			}
		}
		next := 512 + (size+511)&^511
		if next > len(data) {
			t.Fatal("short entry")
		}
		data = data[next:]
	}
	for {
		h, err := r.Next()
		if err == io.EOF && len(bytes.Trim(data, "\x00")) == 0 {
			return
		}
		if err != nil || h.Typeflag == tar.TypeReg {
			t.Fatal("unexpected trailing data")
		}
	}
}

// Optional differential probe. Downloaded inputs stay outside the source tree.
func TestAlpineIndexes(t *testing.T) {
	for _, distro := range []string{"3.20", "3.22", "3.24"} {
		probe := func(t *testing.T, file string) {
			raw, err := os.ReadFile("../../../.cache/apk-" + file)
			if os.IsNotExist(err) {
				t.Skip("no local probe")
			}
			if err != nil || len(raw) > maxPacked {
				t.Fatal("probe input")
			}
			_, in := newFixture(t, false)
			if got := unpack(in, &installed{}, raw, distro); got != "read" {
				t.Fatal(got)
			}
			r := bytes.NewReader(raw)
			for r.Len() > 0 {
				gz, err := gzip.NewReader(r)
				if err != nil {
					t.Fatal(err)
				}
				gz.Multistream(false)
				data, err := io.ReadAll(io.LimitReader(gz, maxExpanded+1))
				if err != nil || len(data) > maxExpanded || gz.Close() != nil {
					t.Fatal("gzip")
				}
				compareTar(t, data)
			}
		}
		t.Run(distro, func(t *testing.T) { probe(t, distro+".tar.gz") })
		for _, pocket := range []string{"main", "community"} {
			t.Run(distro+"/"+pocket, func(t *testing.T) {
				probe(t, "v"+distro+"-"+pocket+".tgz")
			})
		}
	}
}
