package detect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/bom"
	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

const (
	maxSyftBinaryBytes = 512 << 20
	maxSyftOutputBytes = 64 << 20
	maxSyftComponents  = 20_000
	maxSyftDepth       = 8
)

// SyftRunner starts the verified program and returns its standard output.
// program is the opened file that was checked; the runner executes exactly
// that file, not whatever lies at its path by then.
type SyftRunner func(ctx context.Context, program *os.File, args []string) ([]byte, error)

// SyftArgs is the one command line the collector uses, for one directory. Only
// two catalogers run: nested Java archives and the signatures of runtime
// binaries. The search for secrets and file contents is not part of them.
func SyftArgs(directory string) []string {
	return []string{
		"scan", "dir:" + directory,
		"--output", "cyclonedx-json",
		"--override-default-catalogers", "java-archive-cataloger,binary-classifier-cataloger",
		"--exclude", "./**/.env*",
		"--quiet",
	}
}

type limitedBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (b *limitedBuffer) Write(data []byte) (int, error) {
	if b.buffer.Len()+len(data) > b.limit {
		return 0, errors.New("output too large")
	}
	return b.buffer.Write(data)
}

// RunSyft is the SyftRunner of the real program: it executes the opened file
// through its descriptor, with no environment of the collector, no input,
// bounded output, and errors without the program's text.
func RunSyft(ctx context.Context, program *os.File, args []string) ([]byte, error) {
	// The child gets the file as descriptor 3 and executes it by that descriptor.
	command := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
	command.Args[0] = "syft"
	command.ExtraFiles = []*os.File{program}
	command.Env = []string{
		"PATH=/nonexistent", "HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent", "XDG_CONFIG_DIRS=/nonexistent",
		"SYFT_CHECK_FOR_APP_UPDATE=false", "SYFT_CACHE_DIR=/nonexistent",
	}
	command.Dir = "/"
	output := &limitedBuffer{limit: maxSyftOutputBytes}
	command.Stdout = output
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return nil, errors.New("syft did not finish successfully")
	}
	return output.buffer.Bytes(), nil
}

// OpenSyft opens the program and checks on the opened file that it is the one
// the configuration fixes: owned by the administrator, not writable by others,
// in directories nobody else can change, and of the stated checksum. The
// caller executes the returned file and closes it.
func OpenSyft(files fsaccess.FS, syft *config.Syft, ownerUID uint32) (*os.File, bool) {
	opened, err := fsaccess.OpenAdminFile(files, syft.Path, ownerUID)
	if err != nil {
		return nil, false
	}
	program, ok := opened.(*os.File)
	if !ok {
		opened.Close()
		return nil, false
	}
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(program, maxSyftBinaryBytes+1))
	if err != nil || written > maxSyftBinaryBytes || hex.EncodeToString(hash.Sum(nil)) != syft.SHA256 {
		program.Close()
		return nil, false
	}
	return program, true
}

type syftComponent struct {
	Type       string          `json:"type"`
	Group      string          `json:"group"`
	Name       string          `json:"name"`
	Version    string          `json:"version"`
	Purl       string          `json:"purl"`
	CPE        string          `json:"cpe"`
	Components []syftComponent `json:"components"`
}

var (
	// Names of packages as ecosystems write them; nothing with spaces, slashes
	// at the start or other signs of a path or a sentence.
	syftName    = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9._+@:/-]{0,199}$`)
	syftVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+~:-]{0,99}$`)
	cpePart     = regexp.MustCompile(`^[a-z0-9][a-z0-9._~\\-]{0,99}$`)
)

// reducedCPE keeps part, vendor, product and version of a CPE 2.3 name. The
// other fields (update, edition, target software and hardware, other) are
// free text for the purposes of the collector and are dropped.
func reducedCPE(cpe string) string {
	fields := strings.Split(cpe, ":")
	if len(fields) != 13 || fields[0] != "cpe" || fields[1] != "2.3" || (fields[2] != "a" && fields[2] != "o" && fields[2] != "h") {
		return ""
	}
	for _, field := range fields[3:6] {
		if !cpePart.MatchString(field) {
			return ""
		}
	}
	return strings.Join(fields[:6], ":") + ":*:*:*:*:*:*:*"
}

// syftComponents takes over name, version and identifiers of the software
// components syft found. Paths, properties, hashes and everything else the
// output carries are dropped. dropped counts software components that were
// not taken over; with any, the result is not everything syft found.
func syftComponents(output []byte, refPrefix string, known map[string]bool) (components []bom.Component, dropped int, ok bool) {
	var document struct {
		BOMFormat  string          `json:"bomFormat"`
		Components []syftComponent `json:"components"`
	}
	if json.Unmarshal(output, &document) != nil || document.BOMFormat != "CycloneDX" {
		return nil, 0, false
	}
	var walk func(items []syftComponent, depth int)
	walk = func(items []syftComponent, depth int) {
		for _, item := range items {
			if len(item.Components) > 0 {
				if depth < maxSyftDepth {
					walk(item.Components, depth+1)
				} else {
					dropped++
				}
			}
			if item.Type != "library" && item.Type != "application" && item.Type != "framework" {
				continue // files and the like are not software components
			}
			if !syftName.MatchString(item.Name) || !syftVersion.MatchString(item.Version) || len(components) >= maxSyftComponents {
				dropped++
				continue
			}
			component := bom.Component{
				Type: item.Type, Name: item.Name, Version: item.Version,
				Properties: []bom.Property{{Name: PropDetectedBy, Value: "syft"}},
			}
			identity := item.Name + "@" + item.Version
			if strings.HasPrefix(item.Purl, "pkg:") && bom.Usable(item.Purl, bom.MaxPurl) && !strings.ContainsAny(item.Purl, " \t") {
				// Qualifiers and subpath can carry paths of the host; the identity does not need them.
				component.Purl = strings.SplitN(strings.SplitN(item.Purl, "?", 2)[0], "#", 2)[0]
				identity = component.Purl
				// The group is part of the package URL of Maven; elsewhere it is not needed.
				if strings.HasPrefix(component.Purl, "pkg:maven/"+item.Group+"/") && syftName.MatchString(item.Group) {
					component.Group = item.Group
				}
			}
			component.CPE = reducedCPE(item.CPE)
			if known[identity] {
				continue
			}
			known[identity] = true
			component.BOMRef = refPrefix + identity
			components = append(components, component)
		}
	}
	walk(document.Components, 0)
	return components, dropped, true
}

func syftRefPrefix(parentRef string, index int) string {
	prefix := "syft/" + strconv.Itoa(index) + "/"
	if parentRef != "" {
		prefix = parentRef + "/" + prefix
	}
	return prefix
}
