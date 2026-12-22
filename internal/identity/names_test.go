package identity_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

func TestNameModes(t *testing.T) {
	open := policy(t, identity.Options{})
	closed := policy(t, identity.Options{NoNames: true})
	for _, tc := range []struct {
		kind   identity.Kind
		input  string
		want   string
		origin identity.Origin
	}{
		{identity.Program, "/opt/qzmark/bin/synth-cli", "synth-cli", identity.Verified},
		{identity.Application, "/srv/synth-app", "synth-app", identity.SystemDirectory},
		{identity.Service, "synth-worker", "synth-worker", identity.Verified},
		{identity.Service, "synth.web", "synth.web", identity.Verified},
		{identity.Image, "synth-image", "synth-image", identity.Verified},
		{identity.Mount, "/var//lib/", "/var/lib", identity.Verified},
		{identity.Mount, "/", "/", identity.Verified},
		{identity.Process, "nginx", "nginx", identity.Unknown},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			a, err := open.Local(tc.kind, identity.Host, tc.input, tc.origin)
			checkedKey(t, a.Key, err)
			checkOutput(t, a, err)
			b, err := closed.Local(tc.kind, identity.Host, tc.input, tc.origin)
			checkedKey(t, b.Key, err)
			checkOutput(t, b, err)
			if a.Label != tc.want || b.Label != "" || a.Key != b.Key {
				t.Fatal("wrong visibility or unstable key across modes")
			}
		})
	}
	p := policy(t, identity.Options{DiscoveryNoLabels: true})
	got, err := p.Local(identity.Application, identity.Host, "/srv/qzmark", identity.SystemDirectory)
	checkedKey(t, got.Key, err)
	checkOutput(t, got, err)
	if got.Label != "" {
		t.Fatal("discovery_no_labels was ignored")
	}
}

func TestBaitLocal(t *testing.T) {
	for _, noNames := range []bool{false, true} {
		p := policy(t, identity.Options{NoNames: noNames})
		hidden := func(kind identity.Kind, value string, origin identity.Origin) {
			t.Helper()
			got, err := p.Local(kind, identity.Host, value, origin)
			checkOutput(t, got, err)
			checkedKey(t, got.Key, err)
			if got.Label != "" {
				t.Fatalf("unexpected local label for %s", kind)
			}
		}
		for _, kind := range []identity.Kind{identity.Program, identity.Application, identity.Mount} {
			for _, prefix := range []string{"/home", "/var/home", "/root", "/tmp", "/var/tmp", "/usr/tmp", "/var/run",
				"/dev/shm", "/run/media", "/media", "/var/lib/docker", "/var/lib/containers"} {
				hidden(kind, prefix+"//qzmark-user/./qzmark-project", identity.Verified)
			}
			hidden(kind, "/srv/account/qzmark", identity.Sensitive)
			hidden(kind, "/srv/qzmark", identity.Unknown)
			hidden(kind, "/srv/qzmark", identity.Verified)
			hidden(kind, "/srv/qzmark/account", identity.PersonDirectory)
			hidden(kind, "/srv/https://qzmark.invalid/qzmark", identity.SystemDirectory)
			for _, token := range []string{"qzmark.invalid", "127.0.0.1", "qzmark#1", "qzmark@x", "qzmark x",
				"app-abcdef", "app-abcdef-2", strings.Repeat("a", 16), strings.Repeat("B", 64)} {
				hidden(kind, "/srv/"+token, identity.SystemDirectory)
			}
		}
		hidden(identity.Mount, "/opt/qzmark", identity.Verified)
		hidden(identity.Service, "qzmark", identity.Unknown)
		hidden(identity.Service, "qzmark", identity.Sensitive)
		hidden(identity.Service, "127.0.0.1", identity.Verified)
		hidden(identity.Service, "qzmark.web", identity.PersonDirectory)
		hidden(identity.Service, strings.Repeat("x.", 32), identity.Verified)
		hidden(identity.Image, "qzmark", identity.Sensitive)
		hidden(identity.Process, "qzmark", identity.Unknown)
		hidden(identity.Process, "nginx-qzmark", identity.Verified)
		hidden(identity.Process, "nginx", identity.Sensitive)
		program, _ := p.Local(identity.Program, identity.Host, "/srv/qzmark", identity.Unknown)
		app, _ := p.Local(identity.Application, identity.Host, "/srv/qzmark", identity.Unknown)
		if program.Key == app.Key {
			t.Fatal("local name domains collided")
		}
	}
}

func TestShortImageID(t *testing.T) {
	p := policy(t, identity.Options{})
	for _, token := range []string{"3f4e5d6c7b8a", "ABCDEF123456", strings.Repeat("a", 13), strings.Repeat("a", 64)} {
		for _, kind := range []identity.Kind{identity.Program, identity.Application, identity.Mount, identity.Process, identity.Service, identity.Image} {
			input := token
			if kind == identity.Program || kind == identity.Application || kind == identity.Mount {
				input = "/data/" + token
			}
			got, err := p.Local(kind, identity.Host, input, identity.Verified)
			checkedKey(t, got.Key, err)
			if got.Label != "" {
				t.Fatalf("hex ID escaped as %s", kind)
			}
		}
	}
}

func TestAccountHomes(t *testing.T) {
	homes := []string{"/export//home/./qzmark/", "/srv/synth", "/data/user"}
	p := policy(t, identity.Options{Homes: homes})
	homes[0] = "/replaced"
	checkOutput(t, p, nil)
	for _, kind := range []identity.Kind{identity.Program, identity.Application, identity.Mount} {
		for _, location := range []string{"/export/home/qzmark", "/export/home/qzmark/project", "/srv/synth/app", "/data/user/bin/cli"} {
			got, err := p.Local(kind, identity.Host, location, identity.SystemDirectory)
			checkOutput(t, got, err)
			checkedKey(t, got.Key, err)
			if got.Label != "" {
				t.Fatalf("home exposed as %s", kind)
			}
		}
	}
	for kind, input := range map[identity.Kind]string{
		identity.Program: "/bin/cli", identity.Application: "/opt/synth", identity.Mount: "/data",
		identity.Process: "nginx", identity.Service: "synth.web", identity.Image: "synth",
	} {
		got, err := p.Local(kind, identity.Host, input, identity.Verified, "/opt/synth", "/export/home/qzmark/project")
		checkOutput(t, got, err)
		checkedKey(t, got.Key, err)
		if got.Label != "" {
			t.Fatalf("home alias exposed as %s", kind)
		}
	}
	got, err := p.Local(identity.Mount, identity.Host, "/data/users", identity.Verified)
	if err != nil || got.Label != "/data/users" {
		t.Fatal("home matched across a path component boundary")
	}
	bad, err := identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{Homes: []string{"/data/../qzmark"}})
	checkOutput(t, bad, err)
	if bad != nil || err == nil {
		t.Fatal("invalid account home silently ignored")
	}
}
