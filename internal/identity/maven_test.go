package identity

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestMavenGroups(t *testing.T) {
	groups := strings.Fields(mavenNames)
	if !slices.IsSorted(groups) || len(groups) != len(publicPackages["maven"]) || len(groups) < 100 {
		t.Fatal("invalid group list")
	}
	p, _ := New(bytes.Repeat([]byte{7}, 32), Options{NoNames: true})
	other, _ := New(bytes.Repeat([]byte{8}, 32), Options{NoNames: true})
	key, _ := p.Instance("java", Host, "/app/x.jar")
	pub, err := p.Maven(key, "org.springframework", "spring-core", false)
	if err != nil || pub.PublicName != "spring-core" {
		t.Fatal("public group")
	}
	private, err := p.Maven(key, "org.springframework", "spring-core", true)
	if err != nil || private.PublicName != "" || private.Key != pub.Key {
		t.Fatal("outer archive")
	}
	for _, group := range []string{"ORG.SPRINGFRAMEWORK", "org.springframework.qzmark", "com.qzmark", ""} {
		a, err := p.Maven(key, group, "internal", false)
		b, _ := other.Maven(key, group, "internal", false)
		if err != nil || a.Key == "" || a.Key == b.Key || a.PublicName != "" {
			t.Fatal("private package")
		}
	}
}

func TestExactPackages(t *testing.T) {
	for _, tc := range []struct {
		ecosystem, data, name string
	}{
		{"npm", npmNames, "@babel/core"},
		{"npm", npmNames, "@babel/traverse"},
		{"npm", npmNames, "@openai/codex"},
		{"npm", npmNames, "@anthropic-ai/claude-code"},
		{"npm", npmNames, "lodash"},
		{"composer", composerNames, "laravel/framework"},
		{"composer", composerNames, "symfony/http-foundation"},
		{"pypi", pypiNames, "django"},
		{"cargo", cargoNames, "openssl"},
		{"maven", mavenNames, "org.springframework"},
	} {
		names := strings.Fields(tc.data)
		if !slices.IsSorted(names) || len(names) != len(publicPackages[tc.ecosystem]) || !PublicPackage(tc.ecosystem, tc.name) {
			t.Fatal("invalid index", tc.ecosystem)
		}
		for _, bad := range []string{"", "@qzmark", "qzmark", tc.name + "/qzmark", tc.name + "-qzmark", strings.ToUpper(tc.name)} {
			if PublicPackage(tc.ecosystem, bad) {
				t.Fatal("false match")
			}
		}
	}
	for _, bad := range []string{"@babel", "@babel/qzmark", "@openai/qzmark", "@anthropic-ai/qzmark", "symfony/qzmark"} {
		if PublicPackage("npm", bad) || PublicPackage("composer", bad) {
			t.Fatal("namespace granted")
		}
	}
	if PublicPackage("unknown", "lodash") || PublicPackage("pypi", "lodash") || !PublicPackage("crates.io", "openssl") {
		t.Fatal("wrong ecosystem")
	}
	for _, name := range []string{"@openai/codex", "@anthropic-ai/claude-code"} {
		t.Logf("%s %t", name, PublicPackage("npm", name))
	}
}
