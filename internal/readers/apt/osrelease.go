package apt

import (
	"bufio"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func OSRelease() contract.Spec {
	return contract.Spec{
		Family: "osrelease", Group: "os", Kind: "os_release", Target: "os-release",
		Files: []string{"/etc/os-release", "/usr/lib/os-release"},
		Read:  readOS,
	}
}

var (
	osID     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	osVer    = regexp.MustCompile(`^[0-9][0-9a-zA-Z._-]{0,31}$`)
	codename = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

type release struct {
	id, version, code, ubuntu, like string
}

func readOS(in contract.Input) contract.Result {
	if !in.Budget.Reserve(512 << 10) {
		return failed("truncated")
	}
	defer in.Budget.Release(512 << 10)
	os, status := system(in)
	if status != "read" {
		return failed(status)
	}
	c := contract.Component{Type: "operating-system", BOMRef: "os", Name: os.id, Version: os.version}
	for _, field := range []contract.Property{
		{Name: "secmon:version-codename", Value: os.code},
		{Name: "secmon:id-like", Value: os.like},
		{Name: "secmon:ubuntu-codename", Value: os.ubuntu},
	} {
		if field.Value != "" {
			c.Properties = append(c.Properties, field)
		}
	}
	return contract.Result{Status: "read", Components: []contract.Component{c}}
}

func system(in contract.Input) (release, string) {
	for _, path := range OSRelease().Files {
		var os release
		seen := map[string]bool{}
		status := scanFile(in, path, 64<<10, func(line string) bool {
			line = strings.TrimSpace(line)
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				return true
			}
			key, value = strings.TrimSpace(key), strings.TrimSpace(value)
			if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[0] == value[len(value)-1] {
				value = value[1 : len(value)-1]
			}
			switch key {
			case "ID":
				os.id = strings.ToLower(value)
			case "VERSION_ID":
				if osVer.MatchString(value) {
					os.version = value
				}
			case "VERSION_CODENAME":
				os.code = strings.ToLower(value)
			case "UBUNTU_CODENAME":
				os.ubuntu = strings.ToLower(value)
			case "ID_LIKE":
				if len(value) > 128 {
					return false
				}
				for _, id := range strings.Fields(value) {
					if !osID.MatchString(id) {
						return false
					}
				}
				os.like = strings.Join(strings.Fields(value), " ")
			default:
				return true
			}
			if seen[key] {
				return false
			}
			seen[key] = true
			return true
		})
		if status == "absent" {
			continue
		}
		if status != "read" {
			return release{}, status
		}
		if !osID.MatchString(os.id) {
			return release{}, "invalid"
		}
		if !codename.MatchString(os.code) {
			os.code = ""
		}
		if !codename.MatchString(os.ubuntu) {
			os.ubuntu = ""
		}
		return os, "read"
	}
	return release{}, "absent"
}

// Parser failures are separate from View errors, in particular on side files.
// A final fragment without its newline is not a complete record.
func scanFile(in contract.Input, path string, limit int64, line func(string) bool) string {
	status := "unreadable"
	err := in.Files.WithFile(path, contract.Limits{Read: limit + 1, Memory: 512 << 10}, func(file contract.File) error {
		if file.Resolved() != path && !(path == "/etc/os-release" && file.Resolved() == "/usr/lib/os-release") {
			return nil
		}
		if file.Info().Size < 0 || file.Info().Size > limit {
			status = "truncated"
			return nil
		}
		status = scanLines(in, file, limit, line, path == "/etc/os-release" || path == "/usr/lib/os-release")
		return nil
	})
	if err != nil {
		return failure(err)
	}
	return status
}

func scan(in contract.Input, file io.Reader, limit int64, line func(string) bool) string {
	return scanLines(in, file, limit, line, false)
}

func scanLines(in contract.Input, file io.Reader, limit int64, line func(string) bool, allowFinal bool) string {
	reader := bufio.NewReaderSize(io.LimitReader(file, limit+1), 128<<10)
	for in.Budget.Active() {
		b, err := reader.ReadSlice('\n')
		limit -= int64(len(b))
		switch {
		case limit < 0 || errors.Is(err, bufio.ErrBufferFull):
			return "truncated"
		case err == io.EOF:
			if len(b) != 0 && (!allowFinal || !line(string(b))) {
				return "invalid"
			}
			return "read"
		case err != nil:
			return "unreadable"
		case !line(strings.TrimSuffix(string(b[:len(b)-1]), "\r")):
			return "invalid"
		}
	}
	return "truncated"
}
