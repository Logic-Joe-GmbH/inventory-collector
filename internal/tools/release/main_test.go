package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The checks of the signature run ssh-keygen as every server does; the keys of the tests are
// made at run time and never leave the temporary directory.

const testSums = "1111111111111111111111111111111111111111111111111111111111111111  inventory-collector-linux-amd64\n" +
	"2222222222222222222222222222222222222222222222222222222222222222  install.sh\n"

// moduleDir is the directory of the collector module, taken before any test changes directory.
var moduleDir = func() string {
	wd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	return filepath.Join(wd, "..", "..", "..")
}()

// release lays out a collector directory: release.json for version 0.4.0 with testSums, the
// build in dist, and allowed_signers with the given lines.
func release(t *testing.T, keys ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"dist", "release-keys", "scripts"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(root, "dist", "SHA256SUMS"), testSums)
	write(t, filepath.Join(root, keysFile), "# published release keys\n"+lines(keys))
	encoded, err := json.MarshalIndent(record{Version: "0.4.0", SHA256SUMS: testSums}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, recordFile), string(encoded)+"\n")
	script, err := os.ReadFile(filepath.Join(moduleDir, "scripts", "sign-release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "scripts", "sign-release.sh"), string(script))
	t.Chdir(root)
	return root
}

func lines(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return strings.Join(values, "\n") + "\n"
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newKey makes a key pair in dir and returns the path of the private key and its published line.
func newKey(t *testing.T, dir, name string) (string, string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if output, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", path).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, output)
	}
	public, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(public))
	return path, `collector-release namespaces="secmon-collector-release" ` + fields[0] + " " + fields[1]
}

// sign runs scripts/sign-release.sh as the holder of the key does.
func sign(t *testing.T, key string) (string, error) {
	t.Helper()
	output, err := exec.Command("sh", "scripts/sign-release.sh", "-f", key, "--dist", "dist").CombinedOutput()
	return string(output), err
}

func readTestRecord(t *testing.T) record {
	t.Helper()
	recorded, err := readRecord()
	if err != nil {
		t.Fatal(err)
	}
	return recorded
}

func TestReleaseRejectsCandidateFields(t *testing.T) {
	key, line := newKey(t, t.TempDir(), "key")
	release(t, line)
	if err := writeRecord("0.4.2", "dist"); err != nil {
		t.Fatal(err)
	}
	if _, err := sign(t, key); err != nil {
		t.Fatal(err)
	}
	if err := checkRecord("0.4.2", "dist"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(recordFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"candidate":false`, `"candidate":true`, `"candidate":null`, `"version":"0.4.2"`} {
		write(t, recordFile, "{"+field+","+string(data[1:]))
		if err := checkRecord("0.4.2", "dist"); err == nil {
			t.Fatal("unexpected release field accepted")
		}
		for _, name := range []string{signatureFile, signersFile} {
			if _, err := os.Stat(filepath.Join("dist", name)); !os.IsNotExist(err) {
				t.Fatalf("stale %s", name)
			}
		}
	}
}

func TestUnsignedReleaseFailsEvenWhileNoKeyIsPublished(t *testing.T) {
	root := release(t)
	// A signature of an earlier check must not stay beside a build it does not sign.
	write(t, filepath.Join(root, "dist", signatureFile), "stale")
	if err := checkRecord("0.4.0", "dist"); err == nil {
		t.Fatal("unsigned release accepted without keys")
	}
	for _, name := range []string{signatureFile, signersFile} {
		if _, err := os.Stat(filepath.Join(root, "dist", name)); !os.IsNotExist(err) {
			t.Fatalf("%s beside an unsigned build: %v", name, err)
		}
	}
}

func TestOnceAKeyIsPublishedTheReleaseMustBeSigned(t *testing.T) {
	_, line := newKey(t, t.TempDir(), "key")
	release(t, line)
	err := checkRecord("0.4.0", "dist")
	if err == nil || !strings.Contains(err.Error(), "sign-release.sh") {
		t.Fatalf("want the refusal of an unsigned release, got %v", err)
	}
}

func TestSignedByThePublishedKey(t *testing.T) {
	keys := t.TempDir()
	key, line := newKey(t, keys, "key")
	root := release(t, line)
	output, err := sign(t, key)
	if err != nil {
		t.Fatalf("sign-release.sh: %v\n%s", err, output)
	}
	if !strings.Contains(output, `Good "secmon-collector-release" signature for collector-release`) {
		t.Fatalf("no good signature in the output:\n%s", output)
	}
	recorded := readTestRecord(t)
	if recorded.Version != "0.4.0" || recorded.SHA256SUMS != testSums {
		t.Fatalf("the record changed beyond the signature: %+v", recorded)
	}
	if !regexp.MustCompile(`^-----BEGIN SSH SIGNATURE-----\n[A-Za-z0-9+/=\n]+\n-----END SSH SIGNATURE-----\n$`).MatchString(recorded.Signature) {
		t.Fatalf("not an armoured signature: %q", recorded.Signature)
	}
	if err := checkRecord("0.4.0", "dist"); err != nil {
		t.Fatal(err)
	}
	delivered, err := os.ReadFile(filepath.Join(root, "dist", signatureFile))
	if err != nil || string(delivered) != recorded.Signature {
		t.Fatalf("the signature beside the build is not the recorded one: %v", err)
	}
	signers, err := os.ReadFile(filepath.Join(root, "dist", signersFile))
	if err != nil || string(signers) != line+"\n" {
		t.Fatalf("allowed_signers beside the build: %q, %v", signers, err)
	}
	// The line the platform derives from the signature is the published one: ssh-keygen
	// accepts the signature with nothing but that line.
	write(t, filepath.Join(keys, "only"), line+"\n")
	if _, err := verify(filepath.Join(root, "dist", "SHA256SUMS"), filepath.Join(root, "dist", signatureFile), filepath.Join(keys, "only")); err != nil {
		t.Fatal(err)
	}

	// A record of the same build keeps the signature; a record of another list drops it.
	if err := writeRecord("0.4.0", "dist"); err != nil {
		t.Fatal(err)
	}
	if readTestRecord(t).Signature != recorded.Signature {
		t.Fatal("recording the same build lost the signature")
	}
	write(t, filepath.Join(root, "dist", "SHA256SUMS"), strings.Replace(testSums, "2222", "3333", 1))
	if err := writeRecord("0.4.0", "dist"); err != nil {
		t.Fatal(err)
	}
	if readTestRecord(t).Signature != "" {
		t.Fatal("a new list kept the signature of the old one")
	}
}

func TestSignatureThatDoesNotHold(t *testing.T) {
	keys := t.TempDir()
	published, line := newKey(t, keys, "published")
	other, otherLine := newKey(t, keys, "other")

	for name, prepare := range map[string]func(t *testing.T, root string){
		// Signed by a key that is not published.
		"other key": func(t *testing.T, root string) {
			write(t, filepath.Join(root, keysFile), otherLine+"\n")
			if output, err := sign(t, other); err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			write(t, filepath.Join(root, keysFile), line+"\n")
		},
		// Signed for another purpose: the namespace does not hold here.
		"other namespace": func(t *testing.T, root string) {
			sums := filepath.Join(root, "sums")
			write(t, sums, testSums)
			if output, err := exec.Command("ssh-keygen", "-Y", "sign", "-f", published, "-n", "secmon-update-order", sums).CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			signature, err := os.ReadFile(sums + ".sig")
			if err != nil {
				t.Fatal(err)
			}
			recorded := readTestRecord(t)
			recorded.Signature = string(signature)
			encoded, _ := json.MarshalIndent(recorded, "", "  ")
			write(t, filepath.Join(root, recordFile), string(encoded)+"\n")
		},
		// The build is not the list that was signed.
		"changed build": func(t *testing.T, root string) {
			if output, err := sign(t, published); err != nil {
				t.Fatalf("%v\n%s", err, output)
			}
			changed := strings.Replace(testSums, "2222", "3333", 1)
			write(t, filepath.Join(root, "dist", "SHA256SUMS"), changed)
			recorded := readTestRecord(t)
			recorded.SHA256SUMS = changed
			encoded, _ := json.MarshalIndent(recorded, "", "  ")
			write(t, filepath.Join(root, recordFile), string(encoded)+"\n")
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := release(t, line)
			prepare(t, root)
			if err := checkRecord("0.4.0", "dist"); err == nil {
				t.Fatal("the check took a signature that does not hold")
			}
			if _, err := os.Stat(filepath.Join(root, "dist", signatureFile)); !os.IsNotExist(err) {
				t.Fatalf("a signature that does not hold stays beside the build: %v", err)
			}
		})
	}
}

func TestSignScriptRefusesWhatItCannotStandBy(t *testing.T) {
	keys := t.TempDir()
	key, line := newKey(t, keys, "key")
	_, otherLine := newKey(t, keys, "other")

	// Without a build of one's own: nothing is signed.
	release(t, line)
	if output, err := exec.Command("sh", "scripts/sign-release.sh", "-f", key).CombinedOutput(); err == nil || !strings.Contains(string(output), "--dist fehlt") {
		t.Fatalf("signed without a build of one's own: %v\n%s", err, output)
	}
	// No published key yet: nothing is signed.
	release(t)
	if output, err := sign(t, key); err == nil || !strings.Contains(output, "nennt noch keinen Schlüssel") {
		t.Fatalf("signed without a published key: %v\n%s", err, output)
	}
	// The key that signs is not the published one: release.json stays as it was.
	release(t, otherLine)
	before, _ := os.ReadFile(recordFile)
	if output, err := sign(t, key); err == nil || !strings.Contains(output, "gilt nicht") {
		t.Fatalf("signed with a key that is not published: %v\n%s", err, output)
	}
	after, _ := os.ReadFile(recordFile)
	if string(before) != string(after) {
		t.Fatal("release.json changed although nothing was signed")
	}
	// A build of one's own that is not the recorded one.
	root := release(t, line)
	other := filepath.Join(root, "mine")
	os.MkdirAll(other, 0o755)
	write(t, filepath.Join(other, "SHA256SUMS"), strings.Replace(testSums, "1111", "4444", 1))
	if output, err := exec.Command("sh", "scripts/sign-release.sh", "-f", key, "--dist", other).CombinedOutput(); err == nil || !strings.Contains(string(output), "nicht die aufgezeichnete Liste") {
		t.Fatalf("signed although the own build differs: %v\n%s", err, output)
	}
}

func TestPublishedKeysHaveOneForm(t *testing.T) {
	_, line := newKey(t, t.TempDir(), "key")
	for _, bad := range []string{
		line + " a comment",
		strings.Replace(line, `namespaces="secmon-collector-release" `, `cert-authority namespaces="secmon-collector-release" `, 1),
		strings.Replace(line, "secmon-collector-release", "file", 1),
		strings.Replace(line, "collector-release ", "someone ", 1),
		"collector-release namespaces=\"secmon-collector-release\" ssh-rsa AAAAB3NzaC1yc2E",
	} {
		release(t, bad)
		if _, err := publishedKeys(keysFile); err == nil {
			t.Errorf("took %q as a key", bad)
		}
	}
	release(t, line)
	keys, err := publishedKeys(keysFile)
	if err != nil || len(keys) != 1 || keys[0] != line {
		t.Fatalf("published keys: %v, %v", keys, err)
	}
}

// The second channel: the lines of the keys stand, exactly as in
// allowed_signers, in README.md and on the static page; while no key is published, both say so.
func TestPublishedKeysStandInReadmeAndOnThePage(t *testing.T) {
	keys, err := publishedKeys(filepath.Join(moduleDir, keysFile))
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)<!-- release-keys -->\n(.*?)<!-- /release-keys -->`)
	for _, name := range []string{"README.md", "docs/index.html"} {
		data, err := os.ReadFile(filepath.Join(moduleDir, name))
		if err != nil {
			t.Fatal(err)
		}
		found := block.FindAllSubmatch(data, -1)
		if len(found) != 1 {
			t.Fatalf("%s: want one block <!-- release-keys --> … <!-- /release-keys -->, found %d", name, len(found))
		}
		var shown []string
		for _, line := range strings.Split(string(found[0][1]), "\n") {
			if keyLine.MatchString(strings.TrimSpace(line)) {
				shown = append(shown, strings.TrimSpace(line))
			}
		}
		if strings.Join(shown, "\n") != strings.Join(keys, "\n") {
			t.Errorf("%s shows the key lines\n%s\nallowed_signers publishes\n%s", name, strings.Join(shown, "\n"), strings.Join(keys, "\n"))
		}
		if len(keys) == 0 && !strings.Contains(string(found[0][1]), "PLACEHOLDER") {
			t.Errorf("%s: while no key is published, the block says PLACEHOLDER", name)
		}
	}
}

// What the texts say about the signature holds in every state: while the placeholder
// stands, README and page say that no key is published and the
// version is not signed, and the record carries no signature; once a key stands there, the
// block is no placeholder. The record is then signed, or it is a new version on its way to
// the holder of the key: that one the check of the release refuses until it is signed
// (TestOnceAKeyIsPublishedTheReleaseMustBeSigned), so it never goes out unsigned. A signature
// while no key is published is never right. No text claims a signature without
// condition, and every text says that a command without the key line is not from Logic Joe
// once a key is published; a release without a signature only when it appears after the key.
func TestTextsSayWhatTheStateOfTheSignatureIs(t *testing.T) {
	keys, err := publishedKeys(filepath.Join(moduleDir, keysFile))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(moduleDir, recordFile))
	if err != nil {
		t.Fatal(err)
	}
	var recorded record
	if err := json.Unmarshal(data, &recorded); err != nil {
		t.Fatal(err)
	}
	if len(keys) == 0 && recorded.Signature != "" {
		t.Errorf("release.json is signed, and no key is published")
	}
	block := regexp.MustCompile(`(?s)<!-- release-keys -->\n(.*?)<!-- /release-keys -->`)
	for name, needs := range map[string][]string{
		"README.md":       {"Sobald oben ein Schlüssel steht, gilt:", "ein Befehl ohne Schlüsselzeile sind nicht von Logic Joe", "die nach dem Schlüssel erscheint", "Ältere Versionen, die vor dem Schlüssel erschienen sind", "Kundenunterlage"},
		"docs/index.html": {"Sobald oben ein Schlüssel steht, gilt:", "Ein Befehl ohne diese Schlüsselzeile", "die nach dem Schlüssel erscheint", "that appears after the key", "Kundenunterlage"},
		"SECURITY.md":     {"Ein Befehl ohne die Schlüsselzeile", "Kundenunterlage", "security@logic-joe.com"},
	} {
		text, err := os.ReadFile(filepath.Join(moduleDir, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, need := range needs {
			if !strings.Contains(string(text), need) {
				t.Errorf("%s does not say %q", name, need)
			}
		}
		for _, claim := range []string{"Releases are signed", "Jede Veröffentlichung ist mit diesem Schlüssel signiert", "liegt auf einem Hardware-Schlüssel", "(Signatur, Prüfsumme der Liste, jede Datei)", "eine Version ohne Signatur sind nicht von Logic Joe", "a release without a signature are not from Logic Joe"} {
			if strings.Contains(string(text), claim) {
				t.Errorf("%s claims %q without condition", name, claim)
			}
		}
		if name == "SECURITY.md" {
			continue
		}
		inBlock := string(block.FindSubmatch(text)[1])
		if len(keys) == 0 {
			for _, need := range []string{"Noch kein Schlüssel veröffentlicht", "Diese Version ist nicht signiert", "This version is not signed"} {
				if !strings.Contains(inBlock, need) {
					t.Errorf("%s: while no key is published, the block says %q", name, need)
				}
			}
		} else if strings.Contains(inBlock, "PLACEHOLDER") {
			t.Errorf("%s: a key is published, and the block still says PLACEHOLDER", name)
		}
	}
}
