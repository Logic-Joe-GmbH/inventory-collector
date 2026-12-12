// Command release writes the collector's own bill of materials (CycloneDX) and
// the checksums of the built artifacts. It reads what the Go toolchain has
// recorded in the binaries, so the list is what was built, not what was meant.
//
//	release VERSION DIRECTORY          bill of materials and SHA256SUMS in DIRECTORY
//	release record VERSION DIRECTORY   writes release.json: what the platform offers for download
//	release check VERSION DIRECTORY    fails when release.json does not describe DIRECTORY
//
// release.json (in the collector's directory) holds the version and SHA256SUMS of the
// release as the repository records it, and the signature of that list once the holder of
// the release key has signed it (scripts/sign-release.sh). The platform reads it to show the
// expected checksums and the key line in its commands; the image of the ingest service and
// CI check their own build against it, so the checksums the operator is shown and the files
// the service delivers come from two places.
//
// check also checks the signature with ssh-keygen against the published keys
// (release-keys/allowed_signers) and puts it beside the build as SHA256SUMS.sig, together
// with the published lines as allowed_signers: the service delivers both with the other
// files. As long as no key is published, a release without a signature passes; once a key
// is published, a release must carry a valid signature of it.
package main

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type component struct {
	Type    string `json:"type"`
	BOMRef  string `json:"bom-ref"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Purl    string `json:"purl,omitempty"`
	Hashes  []hash `json:"hashes,omitempty"`
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "release:", err)
	os.Exit(1)
}

// installationFiles are delivered with the binaries and listed in SHA256SUMS
// after them, in this order (scripts/build-in-image.sh copies them into dist).
var installationFiles = []string{
	"install.sh",
	"uninstall.sh",
	"inventory-collector.service",
	"inventory-collector.timer",
	"inventory-collector-discover.service",
	"sysusers.d-inventory-collector.conf",
	"NOTICE",
}

// record is the content of release.json.
type record struct {
	Version    string `json:"version"`
	SHA256SUMS string `json:"sha256sums"`
	// Signature is the OpenSSH signature of SHA256SUMS (ssh-keygen -Y sign, namespace
	// secmon-collector-release), made by scripts/sign-release.sh on the computer of the person
	// who holds the release key. Empty: the release is not signed.
	Signature string `json:"sha256sums_signature,omitempty"`
}

const (
	recordFile = "release.json"
	// keysFile lists the published release keys, one line each, in the format of
	// ssh-keygen -Y verify -f. The same lines stand in README.md and docs/index.html.
	keysFile = "release-keys/allowed_signers"
	// principal and namespace of every release signature; the namespace keeps a signature
	// made for anything else from counting here.
	principal = "collector-release"
	namespace = "secmon-collector-release"
	// Beside the build: the signature and the published lines, delivered with the files.
	signatureFile = "SHA256SUMS.sig"
	signersFile   = "allowed_signers"
)

// keyLine is the one form a published line has: no options but the namespace, no comment.
// The platform puts the line into its commands as it stands, and a person compares it with
// the published one character by character.
var keyLine = regexp.MustCompile(`^collector-release namespaces="secmon-collector-release" (ssh-ed25519|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]+={0,2}$`)

func main() {
	var err error
	switch {
	case len(os.Args) == 4 && os.Args[1] == "record":
		err = writeRecord(os.Args[2], os.Args[3])
	case len(os.Args) == 4 && os.Args[1] == "check":
		err = checkRecord(os.Args[2], os.Args[3])
	case len(os.Args) == 3:
		build(os.Args[1], os.Args[2])
	default:
		err = errors.New("usage: release VERSION DIRECTORY | release record VERSION DIRECTORY | release check VERSION DIRECTORY")
	}
	if err != nil {
		fail(err)
	}
}

func readRecord() (record, error) {
	var recorded record
	data, err := os.ReadFile(recordFile)
	if err != nil {
		return recorded, err
	}
	if err := json.Unmarshal(data, &recorded); err != nil {
		return recorded, fmt.Errorf("%s: %w", recordFile, err)
	}
	return recorded, nil
}

// writeRecord records the build in dir as the release. A signature stays only while it is
// the signature of the same list: a new build of the same version, byte for byte the same,
// keeps it; anything else needs a new one.
func writeRecord(version, dir string) error {
	sums, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return err
	}
	next := record{Version: version, SHA256SUMS: string(sums)}
	if previous, err := readRecord(); err == nil && previous.Version == next.Version && previous.SHA256SUMS == next.SHA256SUMS {
		next.Signature = previous.Signature
	}
	encoded, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(recordFile, append(encoded, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: version %s\n%s", recordFile, version, sums)
	if next.Signature == "" {
		fmt.Println("Not signed yet: scripts/sign-release.sh, by who holds the release key.")
	} else {
		fmt.Println("The signature stays: the list is the one it signs.")
	}
	return nil
}

// publishedKeys reads the lines of the published keys; comments and empty lines are no keys.
// A line of another form is an error, not a key that is left out.
func publishedKeys(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keys []string
	for number, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !keyLine.MatchString(line) {
			return nil, fmt.Errorf("%s, line %d: not of the form %s", path, number+1, keyLine)
		}
		keys = append(keys, line)
	}
	return keys, nil
}

func checkRecord(version, dir string) error {
	sumsPath := filepath.Join(dir, "SHA256SUMS")
	sums, err := os.ReadFile(sumsPath)
	if err != nil {
		return err
	}
	recorded, err := readRecord()
	if err != nil {
		return err
	}
	if recorded.Version != version || recorded.SHA256SUMS != string(sums) {
		return fmt.Errorf("%s does not describe this build (version %s):\n%s\nRecorded for version %s:\n%s\nIf the change of the collector is meant, record the release: scripts/record-release.sh", recordFile, version, sums, recorded.Version, recorded.SHA256SUMS)
	}
	digest := sha256.Sum256(sums)
	fmt.Printf("%s describes this build: version %s, SHA-256 of SHA256SUMS %s\n", recordFile, version, hex.EncodeToString(digest[:]))

	keys, err := publishedKeys(keysFile)
	if err != nil {
		return err
	}
	// What an earlier check put beside the build must not outlive the record it came from.
	for _, name := range []string{signatureFile, signersFile} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if recorded.Signature == "" {
		if len(keys) > 0 {
			return fmt.Errorf("%s is not signed, but %s publishes a release key: who holds it signs the release with scripts/sign-release.sh", recordFile, keysFile)
		}
		fmt.Printf("Not signed: %s publishes no release key yet. The platform shows the command without a signature and says so.\n", keysFile)
		return nil
	}
	if len(keys) == 0 {
		return fmt.Errorf("%s carries a signature, but %s publishes no release key", recordFile, keysFile)
	}
	signaturePath := filepath.Join(dir, signatureFile)
	if err := os.WriteFile(signaturePath, []byte(recorded.Signature), 0o644); err != nil {
		return err
	}
	good, err := verify(sumsPath, signaturePath, keysFile)
	if err != nil {
		os.Remove(signaturePath)
		return fmt.Errorf("the signature in %s is not a valid signature of this SHA256SUMS by a key of %s: %w", recordFile, keysFile, err)
	}
	if err := os.WriteFile(filepath.Join(dir, signersFile), []byte(strings.Join(keys, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("Signed: %s\n", good)
	return nil
}

// verify runs ssh-keygen -Y verify, the same check the command on a server runs.
func verify(sumsPath, signaturePath, keysPath string) (string, error) {
	sums, err := os.Open(sumsPath)
	if err != nil {
		return "", err
	}
	defer sums.Close()
	var output bytes.Buffer
	command := exec.Command("ssh-keygen", "-Y", "verify", "-f", keysPath, "-I", principal, "-n", namespace, "-s", signaturePath)
	command.Stdin = sums
	command.Stdout = &output
	command.Stderr = &output
	if err := command.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(output.String()))
	}
	return strings.TrimSpace(output.String()), nil
}

func build(version, dir string) {
	binaries, err := filepath.Glob(filepath.Join(dir, "inventory-collector-linux-*"))
	if err != nil || len(binaries) == 0 {
		fail(fmt.Errorf("no binaries in %s", dir))
	}
	sort.Strings(binaries)

	modules := map[string]component{}
	var artifacts []component
	var sums strings.Builder
	goVersion, mainModule := "", ""
	for _, path := range binaries {
		data, err := os.ReadFile(path)
		if err != nil {
			fail(err)
		}
		digest := sha256.Sum256(data)
		sum := hex.EncodeToString(digest[:])
		name := filepath.Base(path)
		fmt.Fprintf(&sums, "%s  %s\n", sum, name)
		artifacts = append(artifacts, component{
			Type: "file", BOMRef: "artifact:" + name, Name: name, Version: version,
			Hashes: []hash{{Alg: "SHA-256", Content: sum}},
		})
		info, err := buildinfo.ReadFile(path)
		if err != nil {
			fail(err)
		}
		goVersion, mainModule = info.GoVersion, info.Main.Path
		for _, dep := range info.Deps {
			module := dep
			if dep.Replace != nil {
				module = dep.Replace
			}
			purl := "pkg:golang/" + module.Path + "@" + module.Version
			modules[purl] = component{Type: "library", BOMRef: purl, Name: module.Path, Version: module.Version, Purl: purl}
		}
	}
	// The standard library is the one thing every Go program is made of.
	stdlib := "pkg:golang/stdlib@" + strings.TrimPrefix(goVersion, "go")
	modules[stdlib] = component{Type: "library", BOMRef: stdlib, Name: "stdlib", Version: goVersion, Purl: stdlib}

	keys := make([]string, 0, len(modules))
	for key := range modules {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	components := []component{}
	dependsOn := []string{}
	for _, key := range keys {
		components = append(components, modules[key])
		dependsOn = append(dependsOn, key)
	}
	subject := component{
		Type: "application", BOMRef: "pkg:golang/" + mainModule + "@" + version,
		Name: "inventory-collector", Version: version, Purl: "pkg:golang/" + mainModule + "@" + version,
	}
	document := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"version":     1,
		"metadata": map[string]any{
			"lifecycles": []map[string]string{{"phase": "build"}},
			"component":  map[string]any{"type": subject.Type, "bom-ref": subject.BOMRef, "name": subject.Name, "version": subject.Version, "purl": subject.Purl, "components": artifacts},
		},
		"components":   components,
		"dependencies": []map[string]any{{"ref": subject.BOMRef, "dependsOn": dependsOn}},
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		fail(err)
	}
	bomName := "inventory-collector.cdx.json"
	if err := os.WriteFile(filepath.Join(dir, bomName), append(encoded, '\n'), 0o644); err != nil {
		fail(err)
	}
	digest := sha256.Sum256(append(encoded, '\n'))
	fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(digest[:]), bomName)
	for _, name := range installationFiles {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			fail(err)
		}
		digest := sha256.Sum256(data)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(digest[:]), name)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o644); err != nil {
		fail(err)
	}
}
