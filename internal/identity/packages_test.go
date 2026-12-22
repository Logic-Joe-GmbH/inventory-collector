package identity_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

func private(t *testing.T, got identity.Package, err error) {
	t.Helper()
	checkOutput(t, got, err)
	checkedKey(t, got.Key, err)
	if got.PublicName != "" || got.Version != "" {
		t.Fatal("private package exposed a coordinate")
	}
}

func TestRegistryEvidence(t *testing.T) {
	const version = "1.2.3"
	for _, tc := range []struct{ ecosystem, name, source string }{
		{"npm", "@synth/cli", "https://registry.npmjs.org/@synth/cli/-/cli-1.2.3.tgz"},
		{"npm", "synth-cli", "https://registry.npmjs.org/synth-cli/-/synth-cli-1.2.3.tgz"},
		{"cargo", "synth-cli", "registry+https://github.com/rust-lang/crates.io-index"},
	} {
		for _, noNames := range []bool{false, true} {
			p := policy(t, identity.Options{NoNames: noNames})
			proof := identity.Evidence{Name: tc.name, Version: version, Source: tc.source}
			got, err := p.Tool(tc.ecosystem, tc.name, version, proof)
			checkedKey(t, got.Key, err)
			if got.PublicName != tc.name || got.Version != version {
				t.Fatal("lost proven public coordinate")
			}
			updated, err := p.Tool(tc.ecosystem, tc.name, "1.2.4", proof)
			private(t, updated, err)
			if updated.Key != got.Key {
				t.Fatal("version or proof changed package key")
			}
			proof.Source += "?qzmark"
			got, err = p.Tool(tc.ecosystem, tc.name, version, proof)
			private(t, got, err)
		}
	}
}

func TestNoLocalRegistrySource(t *testing.T) {
	for _, noNames := range []bool{false, true} {
		p := policy(t, identity.Options{NoNames: noNames})
		for _, tc := range []struct{ ecosystem, name, source string }{
			{"pypi", "qzmark-cli", "https://pypi.org/pypi/qzmark-cli/1.2.3/json"},
			{"pypi", "qzmark-cli", "https://files.pythonhosted.org/packages/qzmark_cli-1.2.3.whl"},
			{"composer", "qzmark/cli", "https://repo.packagist.org/p2/qzmark/cli.json"},
			{"composer", "qzmark/cli", "https://packagist.org/downloads/"},
		} {
			proof := identity.Evidence{Name: tc.name, Version: "1.2.3", Source: tc.source}
			got, err := p.Tool(tc.ecosystem, tc.name, proof.Version, proof)
			private(t, got, err)
		}
	}
}

func TestToolVersionForm(t *testing.T) {
	p := policy(t, identity.Options{})
	for _, version := range []string{"", "qzmark", "1.2.3/qzmark", "1.2.3+qzmark@x"} {
		proof := identity.Evidence{Name: "synth-cli", Version: version, Source: "registry+https://github.com/rust-lang/crates.io-index"}
		got, err := p.Tool("cargo", proof.Name, version, proof)
		private(t, got, err)
	}
}

func TestBaitTool(t *testing.T) {
	const name, version = "qzmark-cli", "1.2.3"
	const source = "https://registry.npmjs.org/qzmark-cli/-/qzmark-cli-1.2.3.tgz"
	registry, err := url.Parse(source)
	if err != nil || registry.User != nil || registry.Host != "registry.npmjs.org" {
		t.Fatal("invalid npm control")
	}
	host := registry.Hostname()
	for _, noNames := range []bool{false, true} {
		p := policy(t, identity.Options{NoNames: noNames})
		check := func(t *testing.T, records ...identity.Evidence) {
			t.Helper()
			got, err := p.Tool("npm", name, version, records...)
			private(t, got, err)
		}
		check(t)
		check(t, identity.Evidence{Name: name, Version: version})
		check(t, identity.Evidence{Name: "other", Version: version, Source: source})
		check(t, identity.Evidence{Name: name, Version: "1.2.4", Source: source})
		good := identity.Evidence{Name: name, Version: version, Source: source}
		got, err := p.Tool("npm", name, version, good)
		checkedKey(t, got.Key, err)
		if got.PublicName != name || got.Version != version {
			t.Fatal("canonical npm source rejected")
		}
		reject := func(t *testing.T, bad string) {
			t.Helper()
			proof := identity.Evidence{Name: name, Version: version, Source: bad}
			check(t, proof)
			check(t, good, proof)
			check(t, proof, good)
		}
		for _, bad := range []string{
			"http://registry.npmjs.org", "https://registry.npmjs.org.invalid", "https://registry.npmjs.org:443",
			"https://registry.npmjs.org/%2e%2e", "https://pypi.org", "file:///qzmark",
		} {
			reject(t, bad+registry.Path)
		}
		// Change only the authority of the proven tarball, one case at a time.
		for _, tc := range []struct{ label, host, user string }{
			{"subdomain", "sub." + host, ""},
			{"trailing-dot", host + ".", ""},
			{"registry-as-user", "qzmark.invalid", host},
			{"user-at-registry", host, bait},
		} {
			t.Run(tc.label, func(t *testing.T) {
				changed := *registry
				changed.Host = tc.host
				if tc.user != "" {
					changed.User = url.User(tc.user)
				}
				bad := changed.String()
				u, err := url.Parse(bad)
				if err != nil || u.Host != tc.host || (u.User == nil) != (tc.user == "") || u.User.Username() != tc.user {
					t.Fatal("wrong npm authority")
				}
				if _, ok := u.User.Password(); ok {
					t.Fatal("unexpected npm password")
				}
				u.Host, u.User = host, nil
				if u.String() != source {
					t.Fatal("npm mutation changed more than the authority")
				}
				reject(t, bad)
			})
		}
		for _, bad := range []string{source + "#qzmark", source + "?qzmark", source + "\xff", source + "\n",
			strings.ReplaceAll(source, name, "other"), strings.ReplaceAll(source, version, "1.2.4")} {
			check(t, identity.Evidence{Name: name, Version: version, Source: bad})
		}
		for _, bad := range []string{"qzmark@x", "../qzmark", "127.0.0.1", strings.Repeat("a", 64), "app-abcdef"} {
			got, err := p.Tool("npm", bad, version, identity.Evidence{
				Name: bad, Version: version, Source: strings.ReplaceAll(source, name, bad),
			})
			private(t, got, err)
		}
	}
}

func TestBaitGoModule(t *testing.T) {
	for _, noNames := range []bool{false, true} {
		p := policy(t, identity.Options{NoNames: noNames})
		a := instance(t, p, "go_binaries", identity.Host, "/opt/qzmark-a/bin/cli")
		b := instance(t, p, "go_binaries", identity.Host, "/opt/qzmark-b/bin/cli")
		for _, module := range []string{"github.com/qzmark/hidden", "golang.org/xqzmark", "golang.org/x/../qzmark",
			"golang.org/x//qzmark", "golang.org/x/qzmark@host", "golang.org/x/qzmark?x", "golang.org/x/%2fqzmark",
			"golang.org/x/127.0.0.1", "golang.org.qzmark/x/sys", "/home/qzmark", "https://qzmark.invalid"} {
			first, err := p.GoModule(a, module, "v1.0.0")
			private(t, first, err)
			update, err := p.GoModule(a, module, "v1.1.0")
			private(t, update, err)
			other, err := p.GoModule(b, module, "v1.0.0")
			private(t, other, err)
			if first.Key != update.Key || first.Key == other.Key {
				t.Fatal("dependency did not follow its program")
			}
		}
		got, err := p.GoModule(a, "golang.org/x/sys", "v0.1.0")
		checkedKey(t, got.Key, err)
		if got.PublicName != "golang.org/x/sys" || got.Version != "v0.1.0" {
			t.Fatal("lost public module")
		}
		for _, bad := range []string{"qzmark\xff", "qzmark\n", strings.Repeat(bait, 1000)} {
			got, err = p.GoModule(a, bad, "v1.0.0")
			checkOutput(t, got, err)
			if err == nil || got != (identity.Package{}) {
				t.Fatal("invalid module accepted")
			}
			got, err = p.Tool("npm", bad, "1.0.0")
			checkOutput(t, got, err)
			if err == nil || got != (identity.Package{}) {
				t.Fatal("invalid package accepted")
			}
		}
	}
}

func TestGoModuleVersions(t *testing.T) {
	p := policy(t, identity.Options{})
	program := instance(t, p, "go_binaries", identity.Host, "/bin/synth")
	const module = "golang.org/x/net"
	check := func(version, want string) {
		t.Helper()
		got, err := p.GoModule(program, module, version)
		checkOutput(t, got, err)
		checkedKey(t, got.Key, err)
		if got.PublicName != module || got.Version != want {
			t.Errorf("unexpected public module or version for %q", version)
		}
	}
	for _, version := range []string{"v1.2.3", "v2.3.4+incompatible", "v0.0.0-20240102123456-abcdef012345",
		"v1.2.4-0.20240102123456-abcdef012345", "v1.2.3-rc.1.0.20240102123456-abcdef012345",
		"v2.3.4-0.20240102123456-abcdef012345+incompatible"} {
		check(version, version)
	}
	for _, version := range []string{"", "(devel)", "v1.2.3-qzmark.internal.build", "v1.2.3+qzmark", "v1.0.0+incompatible",
		"1.2.3", "v1.2", "v1.2.3.4", "v01.2.3", "v1.02.3", "v1.2.03", "v1.2.3-20240102123456-abcdef012345",
		"v0.0.0-20240230123456-abcdef012345", "v0.0.0-20240102123456-ABCDEF012345", "v0.0.0-20240102123456-abcdef",
		"v1.2.0-0.20240102123456-abcdef012345", "v1.2.3-rc.01.0.20240102123456-abcdef012345"} {
		check(version, "")
	}
}
