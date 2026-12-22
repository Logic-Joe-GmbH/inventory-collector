package java_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"hash/crc32"
	"io"
	"math/rand"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestJavaLoad(t *testing.T) {
	if !*javaLoad {
		t.Skip("requires isolated root")
	}
	const size = 63 << 20
	raw := make([]byte, size)
	n := size/99 - (size >> 10)
	var compressed bytes.Buffer
	for attempt := 0; attempt < 4; attempt++ {
		clear(raw)
		_, _ = rand.New(rand.NewSource(42)).Read(raw[:n])
		compressed.Reset()
		w, err := flate.NewWriter(&compressed, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(raw); err != nil || w.Close() != nil {
			t.Fatal("deflate")
		}
		n += size/99 - compressed.Len()
	}
	ratio := float64(size) / float64(compressed.Len())
	if ratio < 98.9 || ratio > 99.1 {
		t.Fatal("invalid probe", ratio)
	}
	sum := crc32.ChecksumIEEE(raw)
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for i := range 8 {
		member, err := w.CreateRaw(&zip.FileHeader{
			Name: "lib/b" + strconv.Itoa(i) + ".jar", Method: zip.Deflate, CRC32: sum,
			CompressedSize64: uint64(compressed.Len()), UncompressedSize64: size,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(member, bytes.NewReader(compressed.Bytes())); err != nil {
			t.Fatal(err)
		}
	}
	if w.Close() != nil {
		t.Fatal("close")
	}
	bombs := t.TempDir()
	for i := range 40 {
		if err := os.WriteFile(bombs+"/b"+strconv.Itoa(i)+".jar", out.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	next := t.TempDir()
	sample, err := os.ReadFile("../../../.cache/j2-boot.jar")
	if err != nil || os.WriteFile(next+"/good.jar", sample, 0600) != nil {
		t.Fatal("boot sample")
	}
	r, b := registry(t)
	start := time.Now()
	place := applications(bombs, 1)
	good := applications(next, 1).Applications[0]
	good.Key = "next"
	place.Applications = append(place.Applications, good)
	got := r.Run(t.Context(), place)
	elapsed := time.Since(start)
	gap, recovered := false, false
	for _, x := range got {
		switch x.ID {
		case "java_archives:sample0":
			gap = x.Status == "truncated" && x.Skipped >= 40
			t.Logf("40 x %d ratio=%.3f elapsed=%v bytes=%d status=%s skipped=%d", out.Len(), ratio, elapsed, b.Usage().Bytes, x.Status, x.Skipped)
		case "java_archives:next":
			recovered = len(x.Components) >= 16
			t.Logf("next: %s components=%d", x.Status, len(x.Components))
		}
	}
	if !gap || !recovered || r.Hung() || !b.Active() || elapsed >= 30*time.Second {
		t.Fatal("inflation limit or subsequent application")
	}
}
