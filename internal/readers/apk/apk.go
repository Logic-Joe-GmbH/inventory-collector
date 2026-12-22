package apk

import (
	"bufio"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	database     = "/lib/apk/db/installed"
	cache        = "/var/cache/apk"
	repositories = "/etc/apk/repositories"
	maxInstalled = 128 << 20
)

func Slot() contract.Spec {
	return contract.Spec{
		Family: "apk", Group: "packages", Kind: "package_database", Target: "packages:apk",
		Read: read, Owned: owned,
		Files:     []string{database, "/usr" + database},
		SideFiles: []string{cache + "/APKINDEX.*.tar.gz", repositories, "/etc/os-release", "/usr/lib/os-release", "/lib", "/usr/lib"},
		SideDirs:  []string{cache},
	}
}

var (
	packageName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}$`)
	versionForm = regexp.MustCompile(`^[0-9][a-zA-Z0-9._+~-]{0,127}$`)
	revision    = regexp.MustCompile(`-r[0-9]+$`)
	archForm    = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,31}$`)
	release     = regexp.MustCompile(`^([0-9]{1,3}\.[0-9]{1,3})(\.[0-9]{1,4})?$`)
)

type key struct{ name, arch string }

// A virtual package installed by apk may have one leading dot. Keep it
// distinct from the ordinary name. Neither index names nor origins use this.
func virtualName(name string) bool {
	return len(name) <= 128 && strings.HasPrefix(name, ".") && packageName.MatchString(name[1:])
}

// ValidVirtualCoordinate checks the additional installed-package form at
// the generation boundary, with the same spelling and bounds as the reader.
func ValidVirtualCoordinate(name, version, purl string) bool {
	if !virtualName(name) || !versionForm.MatchString(version) {
		return false
	}
	rest, ok := strings.CutPrefix(purl, "pkg:apk/")
	if !ok {
		return false
	}
	rest, alpine := strings.CutPrefix(rest, "alpine/")
	rest, ok = strings.CutPrefix(rest, escape(name)+"@"+version+"?arch=")
	if !ok {
		return false
	}
	rest, source, hasSource := strings.Cut(rest, "&upstream=")
	if hasSource {
		decoded := strings.ReplaceAll(source, "%2B", "+")
		if !packageName.MatchString(decoded) || escape(decoded) != source {
			return false
		}
	}
	arch, distro, hasDistro := strings.Cut(rest, "&distro=alpine-")
	return archForm.MatchString(arch) && (!hasDistro || alpine && strings.Count(distro, ".") == 1 && release.MatchString(distro))
}

type record struct {
	key
	version, source, checksum string
	exact                     bool
}

type installed struct {
	entries map[key]*record
	order   []key
}

func failed(status string) contract.Result {
	if status == "truncated" {
		return contract.Result{Status: status, Skipped: 1}
	}
	return contract.Result{Status: status}
}

func read(in contract.Input) contract.Result {
	db, status := load(in, nil)
	if status != "read" {
		return failed(status)
	}
	namespace, distro := distribution(in)
	// A gap in optional indexes invalidates origin evidence, not the complete
	// installed database. Only omissions from that database count as Skipped.
	pocket, indexes, skipped, _ := matchIndexes(in, db, distro)
	result := contract.Result{Status: "read"}
	for _, k := range db.order {
		if !in.Budget.Active() {
			return failed("truncated")
		}
		p := db.entries[k]
		suffix := ""
		if distro != "" {
			suffix = "&distro=alpine-" + distro
		}
		if p.source != "" {
			suffix += "&upstream=" + escape(p.source)
		}
		url := "pkg:apk/" + namespace + escape(p.name) + "@" + p.version + "?arch=" + p.arch + suffix
		c := contract.Component{Type: "library", Name: p.name, Version: p.version, Purl: url, BOMRef: url}
		origin, evidence := "unknown", ""
		switch {
		case virtualName(p.name):
			// A locally created dependency group can also have a -rN suffix.
		case p.exact && skipped == 0 && distro != "":
			origin, evidence = "distro", "exact_version"
		case !indexes && skipped == 0 && distro != "" && revision.MatchString(p.version) && in.Slot != identity.Host && in.Slot != "":
			origin, evidence = "distro", "image_package_db"
		}
		c.Properties = []contract.Property{{Name: "secmon:package-origin", Value: origin}}
		if evidence != "" {
			c.Properties = append(c.Properties, contract.Property{Name: "secmon:origin-evidence", Value: evidence})
		}
		if evidence == "exact_version" && pocket != "" {
			c.Properties = append(c.Properties, contract.Property{Name: "secmon:origin-repository", Value: pocket})
		}
		result.Components = append(result.Components, c)
	}
	return result
}

func escape(s string) string { return strings.ReplaceAll(s, "+", "%2B") }

func owned(in contract.Input, paths []string) ([]string, error) {
	if len(paths) > 50000 || !in.Budget.Reserve(int64(len(paths))*128) {
		return nil, contract.ErrTooLarge
	}
	defer in.Budget.Release(int64(len(paths)) * 128)
	wanted := map[string]bool{}
	for _, p := range paths {
		wanted[p] = true
	}
	var found []string
	_, status := load(in, func(p string) {
		if wanted[p] {
			found = append(found, p)
			delete(wanted, p)
		}
	})
	if status != "read" {
		return nil, contract.ErrUnreadable
	}
	return found, nil
}

func load(in contract.Input, own func(string)) (*installed, string) {
	if !in.Budget.Active() {
		return nil, "truncated"
	}
	db := &installed{entries: map[key]*record{}}
	status := "invalid"
	// On merged-/usr systems an absent file beyond a symlink is ambiguous
	// to the root. Use the canonical spelling only after comparing both
	// directory identities. No file named by the database is opened.
	file := database
	if lib, err := in.Files.Stat("/lib"); err == nil && lib.IsDir && lib.Ino != 0 {
		if usr, err := in.Files.Stat("/usr/lib"); err == nil && usr.IsDir && usr.Dev == lib.Dev && usr.Ino == lib.Ino {
			file = "/usr" + database
		}
	}
	err := in.Files.WithFile(file, contract.Limits{Read: maxInstalled + 1, Memory: 512 << 10}, func(f contract.File) error {
		if f.Info().Size < 0 || f.Info().Size > maxInstalled {
			status = "truncated"
			return nil
		}
		if f.Resolved() != file {
			return nil
		}
		status = records(in, io.LimitReader(f, maxInstalled+1), true, own, func(p record) string {
			if db.entries[p.key] != nil {
				return "invalid"
			}
			if !in.Budget.Reserve(2048) {
				return "truncated"
			}
			db.entries[p.key] = &p
			db.order = append(db.order, p.key)
			return ""
		})
		return nil
	})
	switch {
	case errors.Is(err, contract.ErrNotExist):
		return nil, "absent"
	case errors.Is(err, contract.ErrTooLarge), errors.Is(err, contract.ErrBudget):
		return nil, "truncated"
	case err != nil:
		return nil, "unreadable"
	}
	return db, status
}

// Both text formats use a blank line after each record. Retain only the
// coordinates and a local comparison key. F and R never become open paths.
func records(in contract.Input, r io.Reader, main bool, own func(string), visit func(record) string) string {
	br := bufio.NewReaderSize(r, 64<<10)
	var p record
	var folder string
	var fields [256]bool
	started, count, lines := false, 0, 0
	for in.Budget.Active() {
		b, err := br.ReadSlice('\n')
		lines++
		switch {
		case lines > 4000000 || errors.Is(err, bufio.ErrBufferFull):
			return "truncated"
		case err == io.EOF:
			if started || len(b) != 0 || count == 0 {
				return "invalid"
			}
			return "read"
		case err != nil:
			return "unreadable"
		case len(b) == 1:
			if !started {
				continue
			}
			validName := packageName.MatchString(p.name) || main && virtualName(p.name)
			if !validName || !versionForm.MatchString(p.version) ||
				!archForm.MatchString(p.arch) || fields['o'] && !packageName.MatchString(p.source) {
				return "invalid"
			}
			count++
			if count > 100000 {
				return "truncated"
			}
			if status := visit(p); status != "" {
				return status
			}
			started, p, folder, fields = false, record{}, "", [256]bool{}
			continue
		case len(b) < 3 || b[1] != ':':
			return "unsupported"
		}
		started = true
		k, raw := b[0], b[2:len(b)-1]
		switch k {
		case 'P', 'V', 'A', 'o', 'C':
			if fields[k] || len(raw) > 128 {
				return "invalid"
			}
			fields[k] = true
			switch k {
			case 'P':
				p.name = string(raw)
			case 'V':
				p.version = string(raw)
			case 'A':
				p.arch = string(raw)
			case 'o':
				p.source = string(raw)
			case 'C':
				p.checksum = string(raw)
			}
		case 'F':
			if !main || len(raw) > 4094 {
				return "invalid"
			}
			folder = "/" + string(raw)
			if path.Clean(folder) != folder || strings.ContainsRune(folder, 0) {
				return "invalid"
			}
		case 'R':
			if !main || folder == "" || len(raw) == 0 || len(raw) > 255 {
				return "invalid"
			}
			name := string(raw)
			if name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
				return "invalid"
			}
			if own != nil {
				own(path.Join(folder, name))
			}
		default:
			if !strings.ContainsRune("SITULmtcDpaZMrkiqfs", rune(k)) {
				return "unsupported"
			}
		}
	}
	return "truncated"
}

func text(in contract.Input, file string) (string, error) {
	const limit = 64 << 10
	var data string
	err := in.Files.WithFile(file, contract.Limits{Read: limit + 1, Memory: 3 * limit}, func(f contract.File) error {
		if f.Resolved() != file && !(file == "/etc/os-release" && f.Resolved() == "/usr/lib/os-release") {
			return contract.ErrDenied
		}
		b, err := contract.ReadAll(f, limit)
		data = string(b)
		return err
	})
	if err != nil || len(data) == 0 || !strings.HasSuffix(data, "\n") {
		if err == nil {
			err = contract.ErrUnreadable
		}
		return "", err
	}
	return data, nil
}

func distribution(in contract.Input) (string, string) {
	data, err := text(in, "/etc/os-release")
	if errors.Is(err, contract.ErrNotExist) {
		data, err = text(in, "/usr/lib/os-release")
	}
	if err != nil {
		return "", ""
	}
	var id, value string
	versionSeen, invalid := false, false
	for line := range strings.SplitSeq(data, "\n") {
		key, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		switch key {
		case "ID":
			if id != "" || v != "alpine" {
				return "", ""
			}
			id = v
		case "VERSION_ID":
			invalid = invalid || versionSeen || !release.MatchString(v)
			versionSeen, value = true, v
		}
	}
	if id == "" {
		return "", ""
	}
	if invalid || !versionSeen {
		return "alpine/", ""
	}
	return "alpine/", release.FindStringSubmatch(value)[1]
}
