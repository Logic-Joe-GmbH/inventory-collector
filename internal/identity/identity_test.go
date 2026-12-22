package identity_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

var keyFormat = regexp.MustCompile("^[0-9a-f]{64}$")

const bait = "qzmark"

func policy(t *testing.T, opts identity.Options) *identity.Policy {
	t.Helper()
	p, err := identity.New(bytes.Repeat([]byte{1}, 32), opts)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func checkOutput(t *testing.T, output any, err error) {
	t.Helper()
	if strings.Contains(fmt.Sprintf("%+v %v", output, err), bait) {
		t.Fatal("bait escaped through result or error")
	}
}

func checkedKey[K ~string](t *testing.T, key K, err error) K {
	t.Helper()
	checkOutput(t, key, err)
	if err != nil || !keyFormat.MatchString(string(key)) {
		t.Fatal("expected a full instance key")
	}
	return key
}

func instance(t *testing.T, p *identity.Policy, family string, slot identity.SlotKey, location string, entries ...string) identity.InstanceKey {
	t.Helper()
	key, err := p.Instance(family, slot, location, entries...)
	return checkedKey(t, key, err)
}

func TestInstallations(t *testing.T) {
	p := policy(t, identity.Options{})
	for _, pair := range [][2]string{
		{"/opt/qzmark-a/php", "/opt/qzmark-b/php"},
		{"/home/qzmark/.nvm/versions/node/v20", "/home/qzmark/.nvm/versions/node/v22"},
		{"/home/qzmark-a/.npm-global/lib/node_modules/cli", "/home/qzmark-b/.npm-global/lib/node_modules/cli"},
	} {
		a := instance(t, p, "runtimes", identity.Host, pair[0])
		b := instance(t, p, "runtimes", identity.Host, pair[1])
		if a == b {
			t.Fatal("two installations of the same class merged")
		}
	}
}

func TestUpdate(t *testing.T) {
	// A reader keys the directory, even when both label and version change.
	type installation struct{ location, version, label string }
	before := installation{"/opt/qzmark/bin", "1.0.0", "qzmark-v1"}
	after := installation{"/opt//qzmark/./bin/", "2.0.0", "qzmark-v2"}
	a := instance(t, policy(t, identity.Options{}), "tools", identity.Host, before.location)
	b := instance(t, policy(t, identity.Options{NoNames: true}), "tools", identity.Host, after.location)
	if a != b {
		t.Fatal("update, normalization or switch changed instance key")
	}
}

func TestKeyID(t *testing.T) {
	p := policy(t, identity.Options{})
	id := p.KeyID()
	mac := hmac.New(sha256.New, bytes.Repeat([]byte{1}, 32))
	mac.Write([]byte("\x00\x00\x00\x0dkey-source-v1\x00\x00\x00\x00"))
	if !keyFormat.MatchString(id) || id != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("unexpected key source domain, framing or encoding")
	}
	if id != policy(t, identity.Options{NoNames: true}).KeyID() {
		t.Fatal("same salt changed key source")
	}
	other, err := identity.New(bytes.Repeat([]byte{2}, 32), identity.Options{})
	if err != nil || other.KeyID() == id || !keyFormat.MatchString(other.KeyID()) {
		t.Fatal("salt change did not yield a new key source")
	}
}

func TestFramingAndDomains(t *testing.T) {
	salt := bytes.Repeat([]byte{1}, 32)
	p, err := identity.New(salt, identity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte("\x00\x00\x00\x0binstance-v1\x00\x00\x00\x04java\x00\x00\x00\x04host\x00\x00\x00\x06/a.jar"))
	salt[0]++
	other, err := identity.New(salt, identity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	a := instance(t, p, "java", identity.Host, "/a.jar")
	if string(a) != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("unexpected encoding, domain, algorithm or salt mutation")
	}
	slot, err := p.Slot("compose", "qzmark", "worker")
	checkedKey(t, slot, err)
	image, err := p.ImageKey("sha256:" + strings.Repeat("a", 64))
	checkedKey(t, image, err)
	label, err := p.Local(identity.Program, identity.Host, "/a.jar", identity.Unknown)
	checkedKey(t, label.Key, err)
	distinct := map[string]bool{}
	for _, key := range []any{
		a, slot, image, label.Key, p.KeyID(),
		instance(t, other, "java", identity.Host, "/a.jar"),
		instance(t, p, "tools", identity.Host, "/a.jar"),
		instance(t, p, "java", slot, "/a.jar"),
		instance(t, p, "java", slot, "/a.jar", "ab", "c"),
		instance(t, p, "java", slot, "/a.jar", "a", "bc"),
		instance(t, p, "java", slot, "/a.jar", "a/bc"),
	} {
		value := fmt.Sprint(key)
		if distinct[value] {
			t.Fatal("distinct identities collided")
		}
		distinct[value] = true
	}
}

func TestInvalidInputs(t *testing.T) {
	for _, salt := range [][]byte{nil, make([]byte, 32), bytes.Repeat([]byte{1}, 31), bytes.Repeat([]byte{1}, 33)} {
		if p, err := identity.New(salt, identity.Options{}); p != nil || err == nil {
			t.Error("accepted invalid salt")
		}
	}
	reject := func(key any, err error) {
		t.Helper()
		checkOutput(t, key, err)
		if !reflect.ValueOf(key).IsZero() || err == nil {
			t.Error("invalid identity was accepted")
		}
	}
	p := policy(t, identity.Options{})
	for _, empty := range []*identity.Policy{nil, {}} {
		if empty.KeyID() != "" {
			t.Fatal("key source without salt")
		}
		reject(empty.Instance("tools", identity.Host, "/qzmark"))
		reject(empty.Slot("compose", "qzmark", "worker"))
		reject(empty.ImageKey("sha256:" + strings.Repeat("a", 64)))
		reject(empty.Local(identity.Program, identity.Host, "/bin/qzmark", identity.Verified))
		reject(empty.Tool("npm", bait, "1.0.0"))
		reject(empty.GoModule(identity.InstanceKey(strings.Repeat("a", 64)), "golang.org/x/net", "v1.0.0"))
	}
	reject(p.Instance("tools", identity.SlotKey(strings.Repeat("0", 64)), "/app"))
	reject(p.GoModule(identity.InstanceKey(strings.Repeat("0", 64)), "golang.org/x/net", "v1.0.0"))
	reject(p.Local(identity.Program, "qzmark", "/bin/qzmark", identity.Verified))
	reject(p.Local("qzmark", identity.Host, "/bin/qzmark", identity.Verified))
	reject(p.Local(identity.Service, identity.Host, bait, identity.Verified, "../qzmark"))
	reject(p.Instance("qzmark!", identity.Host, "/app"))
	reject(p.Instance("tools", "qzmark", "/app"))
	reject(p.Instance("java", identity.Host, "/app", "/qzmark"))
	reject(p.Instance("java", identity.Host, "/app", "a", "b", "c", "qzmark"))
	reject(p.Instance("java", identity.Host, "/app", "../qzmark"))
	reject(p.Slot("compose", "qzmark", "\x00"))
	digest := strings.Repeat("a", 64)
	for _, id := range []string{"sha256:qzmark", digest, "sha512:" + digest, "SHA256:" + digest, "sha256:" + strings.ToUpper(digest),
		"sha256:" + digest[:63], "sha256:" + digest + "a", "sha256:" + digest + "\n", "sha256:" + strings.Repeat("0", 64)} {
		reject(p.ImageKey(id))
	}
	for _, raw := range []string{"", "qzmark", "/../qzmark", "/home/../opt/qzmark", "/qzmark\\a", "/qzmark\x00",
		"/qzmark\n", "/qzmark\u202e", "/qzmark\xff", "/qzmark" + strings.Repeat("x", 256), strings.Repeat("/qzmark", 10000)} {
		reject(p.Instance("tools", identity.Host, raw))
		result, err := p.Local(identity.Program, identity.Host, raw, identity.Verified)
		checkOutput(t, result, err)
		if err == nil || result != (identity.LocalName{}) {
			t.Fatal("malformed path produced a local name")
		}
	}
}

func TestKeyDomainsAreDistinctTypes(t *testing.T) {
	p := policy(t, identity.Options{})
	slot, _ := p.Slot("compose", "synth", "worker")
	image, _ := p.ImageKey("sha256:" + strings.Repeat("a", 64))
	program := instance(t, p, "go_binaries", slot, "/bin/cli")
	label, _ := p.Local(identity.Program, slot, "/bin/cli", identity.Verified)
	pkg, _ := p.GoModule(program, "golang.org/x/net", "v1.0.0")
	seen := map[reflect.Type]bool{}
	for _, key := range []any{slot, image, program, label.Key, pkg.Key} {
		typ := reflect.TypeOf(key)
		if seen[typ] || typ.Kind() != reflect.String || typ.PkgPath() == "" {
			t.Fatal("key domains are interchangeable")
		}
		seen[typ] = true
	}
}
