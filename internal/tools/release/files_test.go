package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDelivery(t *testing.T) {
	t.Chdir("../../..")
	if n := len(delivery("0.4.2").names()); n != 10 {
		t.Fatalf("legacy list has %d files", n)
	}
	for _, version := range []string{"0.6.0", "0.10.0", "1.0.0"} {
		dir := t.TempDir()
		if err := stage(version, dir); err != nil {
			t.Fatal(err)
		}
		l := delivery(version)
		if len(l.names()) != 19 || len(l.binaries()) != 4 {
			t.Fatal("incomplete delivery")
		}
		for _, name := range append(l.binaries(), l.BOM, "VERSION") {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(version+"\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		var sums bytes.Buffer
		for _, name := range l.names() {
			data, err := regular(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), name)
		}
		if err := verifyDelivery(version, dir, sums.Bytes()); err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(sums.String()), "\n") {
			name := strings.Fields(line)[1]
			if verifyDelivery(version, dir, bytes.ReplaceAll(sums.Bytes(), []byte(line+"\n"), nil)) == nil {
				t.Fatalf("accepted missing sum for %s", name)
			}
			path := filepath.Join(dir, name)
			data, _ := regular(path)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if verifyDelivery(version, dir, sums.Bytes()) == nil {
				t.Fatalf("accepted missing file %s", name)
			}
			if err := os.WriteFile(path, data, 0644); err != nil {
				t.Fatal(err)
			}
		}
		check, err := regular(filepath.Join(dir, "inventory-collector-discover-check.sh"))
		if err != nil || !bytes.Contains(check, []byte("empty-run")) || !bytes.Contains(check, []byte("empty-containers-run")) || !bytes.Contains(check, []byte("incoming/")) {
			t.Fatal("missing source checks")
		}
	}
}
