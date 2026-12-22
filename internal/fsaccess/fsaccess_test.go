package fsaccess

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDeniedNames(t *testing.T) {
	for _, name := range []string{".env", ".env.local", ".ENV", "prod.env", ".env.prod.local"} {
		if !DeniedName("/srv/app/"+name, false) {
			t.Errorf("%s must never be opened", name)
		}
	}
	for _, name := range []string{"server.key", "cert.pem", "id_rsa", "id_ed25519.pub", "shadow", "passwd", "authorized_keys", ".htpasswd", "app.log", "keystore.jks", "hostname", "hosts", "credentials.json"} {
		if !DeniedName("/x/"+name, true) {
			t.Errorf("the detection must not open %s", name)
		}
	}
	for _, name := range []string{"composer.lock", "package-lock.json", "pnpm-lock.yaml", "os-release", "status", "RELEASE-NOTES", "environment.txt"} {
		if DeniedName("/x/"+name, true) {
			t.Errorf("%s is refused", name)
		}
	}
}

func TestDpkgListScope(t *testing.T) {
	const dir = "/var/lib/dpkg/info/"
	for _, file := range []string{"passwd.list", "shadow-utils.list", "credentials-helper:amd64.list", "secrets.list"} {
		if DeniedName(dir+file, true) || !DeniedName(file, true) || !DeniedName("/srv/"+file, true) {
			t.Fatal("package list exception escaped its directory")
		}
	}
	for _, file := range []string{"/etc/passwd", "/etc/shadow", dir + "passwd", dir + "passwd.list.bak", dir + "sub/passwd.list", dir + ".env.list", dir + "passwd.LIST", dir + "passwd.key"} {
		if !DeniedName(file, true) {
			t.Fatal("credential allowed")
		}
	}
}

func TestGuardOpensOnlyWhatWasAllowed(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) string {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("content"), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	allowed, other, env := write("composer.lock"), write("other.json"), write(".env")
	index, lock := write("lists/a_Packages"), write("lists/lock")
	if err := os.Symlink(env, filepath.Join(dir, "package-lock.json")); err != nil {
		t.Fatal(err)
	}

	guard := NewGuard(OS{})
	guard.AllowDetection(allowed)
	guard.AllowDetection(env) // even a configuration that names it does not open it
	guard.AllowCore(env)
	guard.AllowDetection(filepath.Join(dir, "package-lock.json"))
	guard.AllowDir(filepath.Join(dir, "lists"), func(name string) bool { return name == "a_Packages" })

	if file, err := guard.Open(allowed); err != nil {
		t.Errorf("allowed file: %v", err)
	} else {
		file.Close()
	}
	if file, err := guard.Open(index); err != nil {
		t.Errorf("file of an allowed directory: %v", err)
	} else {
		file.Close()
	}
	for _, path := range []string{other, env, lock, "relative/composer.lock", filepath.Join(dir, "lists", "..", "other.json")} {
		if _, err := guard.Open(path); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: expected a refusal, got %v", path, err)
		}
	}
	// A link where a lockfile is expected is not followed.
	if _, err := guard.Open(filepath.Join(dir, "package-lock.json")); err == nil {
		t.Error("a symbolic link was followed")
	}
	if _, err := guard.Open(dir); err == nil {
		t.Error("a directory was opened as a file")
	}
	if _, err := guard.ReadDir(dir); !errors.Is(err, ErrDenied) {
		t.Errorf("listing a directory that is not on the list: %v", err)
	}
	if names, err := guard.ReadDir(filepath.Join(dir, "lists")); err != nil || len(names) != 2 {
		t.Errorf("listing the allowed directory: %v %v", names, err)
	}
	for _, path := range guard.Opened() {
		if path == env || path == other || path == lock {
			t.Errorf("recorded as opened: %s", path)
		}
	}
}

func TestReadLimited(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("12345"), 0o644); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadLimited(OS{}, path, 5); err != nil || string(data) != "12345" {
		t.Errorf("at the limit: %q %v", data, err)
	}
	if _, err := ReadLimited(OS{}, path, 4); err == nil {
		t.Error("above the limit: no error")
	}
}
