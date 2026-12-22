package main

import (
	"context"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFirstPublishFailure(t *testing.T) {
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	d, requests := fake(t, []response{reply("[]"), reply("[]")})
	if run(dir, d) != "" {
		t.Fatal("initial success")
	}
	generation := strings.Repeat("a", 32)
	if err := dir.Mkdir("."+generation, 0700); err != nil {
		t.Fatal(err)
	}
	if runGeneration(dir, d, generation) != "write_failed" || len(requests()) != 2 {
		t.Fatal("unexpected fetch after failed publication")
	}
	if _, err := dir.Lstat(filename); !os.IsNotExist(err) {
		t.Fatal("previous generation survived")
	}
}

func TestCleanTemps(t *testing.T) {
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	tmp := "." + strings.Repeat("b", 32)
	link := "." + strings.Repeat("a", 32)
	sub := "." + strings.Repeat("c", 32)
	if dir.Mkdir(sub, 0700) != nil || dir.Symlink("kept", link) != nil {
		t.Fatal("setup")
	}
	keep := []string{"kept", tmp[1:], tmp[:32], tmp + "a", strings.ToUpper(tmp), sub + "/" + tmp}
	for _, name := range append(keep, tmp) {
		if err := dir.WriteFile(name, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	d, _ := fake(t, []response{reply("[]"), reply("[]")})
	if run(dir, d) != "" {
		t.Fatal("run failed")
	}
	if _, err := dir.Lstat(tmp); !os.IsNotExist(err) {
		t.Error("temporary file survived")
	}
	for _, name := range append(keep, link, sub) {
		if _, err := dir.Lstat(name); err != nil {
			t.Error(err)
		}
	}
}

func TestGeneration(t *testing.T) {
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	first, _ := fake(t, []response{reply("[]"), reply("[]")})
	var started atomic.Value
	fetch := first.transport.DialContext
	first.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		data, err := dir.ReadFile(filename)
		s, ok := strict(data)
		if err != nil || !ok || s.Status != "partial" || s.StartedAt != "" {
			t.Error("missing provisional generation")
		}
		started.Store(s.CollectedAt)
		return fetch(ctx, network, address)
	}
	if run(dir, first) != "" {
		t.Fatal("initial success")
	}
	read := func() snapshot {
		data, err := dir.ReadFile(filename)
		s, ok := strict(data)
		if err != nil || !ok {
			t.Fatal("invalid publication")
		}
		return s
	}
	old := read()
	if old.StartedAt != started.Load() {
		t.Fatal("completion lost the time before the first fetch")
	}
	second, _ := fake(t, []response{reply("[]"), {status: 500}})
	dial := second.transport.DialContext
	var seen atomic.Bool
	second.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		data, err := dir.ReadFile(filename)
		s, ok := strict(data)
		if err != nil || !ok || s.Status != "partial" || s.Error != "incomplete" || s.Generation == old.Generation {
			t.Error("old generation still current during fetch")
		}
		seen.Store(true)
		return dial(ctx, network, address)
	}
	if run(dir, second) != "unconfirmed" || !seen.Load() {
		t.Fatal("second fetch")
	}
	s := read()
	if s.Status != "partial" || s.Generation == old.Generation {
		t.Fatal("fallback")
	}
}
