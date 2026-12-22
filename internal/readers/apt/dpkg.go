package apt

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const (
	statusFile = "/var/lib/dpkg/status"
	journal    = "/var/lib/dpkg/updates"
	fragments  = "/var/lib/dpkg/status.d"
	infoDir    = "/var/lib/dpkg/info"
)

var (
	nameForm    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
	archForm    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	versionForm = regexp.MustCompile(`^([0-9]+:)?[0-9A-Za-z][0-9a-zA-Z.+~-]{0,127}$`)
	// Candidate comparisons stay within the update runner's narrower domain.
	candidateForm = regexp.MustCompile(`^([0-9]{1,5}:)?[0-9][0-9a-zA-Z.+~-]{0,127}$`)
	digits        = regexp.MustCompile(`^[0-9]+$`)
	listName      = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}(:[a-z0-9-]{1,32})?\.list$`)
)

type coordinate struct{ name, arch string }

type pkg struct {
	coordinate
	version, source, sourceVersion, state string
	multi, removed, held, fragment        bool
	fragmentName                          string
	best, bestOrigin, pocket, exact       string
	foreign, foreignExact                 bool
	uncomparable                          bool
}

type databaseState struct {
	installed map[coordinate]*pkg
	order     []coordinate
	byName    map[string]map[string]bool
	count     int
	skipped   int
}

// Read only fields with a single-line grammar. Ignore descriptions and
// continuations of other fields, never continuations or duplicates of keys.
func paragraphs(visit func(map[string]string) bool) (func(string) bool, func() bool) {
	var fields map[string]string
	lastKey, broken := false, false
	flush := func() bool {
		if broken {
			fields, lastKey, broken = nil, false, false
			return visit(nil)
		}
		if fields == nil {
			return true
		}
		ok := visit(fields)
		fields = nil
		return ok
	}
	return func(line string) bool {
		if strings.Trim(line, " \t") == "" {
			return flush()
		}
		if broken {
			return true
		}
		if line[0] == ' ' || line[0] == '\t' {
			broken = fields == nil || lastKey
			return true
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" {
			broken = true
			return true
		}
		if fields == nil {
			fields = map[string]string{}
		}
		lastKey = true
		switch key {
		case "Package", "Architecture", "Version", "Source", "Multi-Arch", "Status":
			if _, twice := fields[key]; twice || len(value) > 320 {
				broken = true
				return true
			}
			fields[key] = strings.Clone(strings.TrimSpace(value))
		default:
			lastKey = false
		}
		return true
	}, flush
}

func parseInstalled(fields map[string]string, fragment bool) (*pkg, bool) {
	p := &pkg{coordinate: coordinate{fields["Package"], fields["Architecture"]}, version: fields["Version"], multi: fields["Multi-Arch"] == "same"}
	if !nameForm.MatchString(p.name) || p.arch != "" && !archForm.MatchString(p.arch) {
		return nil, false
	}
	status, present := fields["Status"]
	if fragment && !present {
		status = "install ok installed"
	}
	words := strings.Fields(status)
	if len(words) != 3 || !slices.Contains([]string{"unknown", "install", "hold", "deinstall", "purge"}, words[0]) ||
		(words[1] != "ok" && words[1] != "reinstreq") {
		return nil, false
	}
	p.held = words[0] == "hold"
	switch words[2] {
	case "not-installed", "config-files":
		p.removed, p.state = true, words[2]
		return p, true
	case "installed":
	case "half-installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending":
		p.state = words[2]
	default:
		return nil, false
	}
	if words[1] == "reinstreq" {
		p.state = "reinst-required"
	}
	p.source, p.sourceVersion = p.name, p.version
	if source, exists := fields["Source"]; exists {
		name, version, hasVersion := strings.Cut(source, " ")
		p.source = name
		if hasVersion {
			if len(version) < 3 || version[0] != '(' || version[len(version)-1] != ')' {
				return nil, false
			}
			p.sourceVersion = version[1 : len(version)-1]
		}
	}
	return p, p.arch != "" && validVersion(p.version) && nameForm.MatchString(p.source) && validVersion(p.sourceVersion)
}

func validVersion(v string) bool {
	return len(v) <= 128 && !strings.HasSuffix(v, "-") && versionForm.MatchString(v)
}

// Apply journal replacements in dpkg order, including architecture changes
// when there is just one instance and the pair is not Multi-Arch: same.
func (db *databaseState) put(p *pkg, update bool) bool {
	arches := db.byName[p.name]
	if arches == nil {
		arches = map[string]bool{}
		db.byName[p.name] = arches
	}
	if update {
		key := p.coordinate
		if len(arches) == 1 {
			for arch := range arches {
				only := coordinate{p.name, arch}
				if !p.multi || !db.installed[only].multi {
					key = only
				}
			}
		}
		if p.arch == "" && len(arches) > 1 {
			return false
		}
		if _, seen := db.installed[key]; seen {
			db.installed[key] = nil
			delete(arches, key.arch)
		}
	}
	if p.state == "not-installed" {
		return true
	}
	if p.arch == "" || db.installed[p.coordinate] != nil {
		return false
	}
	if _, seen := db.installed[p.coordinate]; !seen {
		db.order = append(db.order, p.coordinate)
	}
	db.installed[p.coordinate] = p
	arches[p.arch] = true
	return true
}

func (db *databaseState) load(in contract.Input, filename string, limit int64, single, update bool) string {
	count := 0
	full := false
	line, flush := paragraphs(func(fields map[string]string) bool {
		count++
		if single && count > 1 {
			return false
		}
		if db.count >= 50000 || !in.Budget.Reserve(2304) {
			full = true
			return false
		}
		db.count++
		p, ok := parseInstalled(fields, single && !update)
		if ok && single && !update {
			p.fragment, p.fragmentName = true, path.Base(filename)
		}
		if !ok || !db.put(p, update) {
			db.skipped++
		}
		return true
	})
	status := scanFile(in, filename, limit, line)
	if status == "read" && (!flush() || count == 0) {
		status = "invalid"
	}
	if full {
		return "truncated"
	}
	return status
}

func database(in contract.Input) (*databaseState, string) {
	db := &databaseState{installed: map[coordinate]*pkg{}, byName: map[string]map[string]bool{}}
	before, statErr := in.Files.Stat(statusFile)
	if statErr != nil && !errors.Is(statErr, contract.ErrNotExist) {
		return nil, failure(statErr)
	}
	status := db.load(in, statusFile, 128<<20, false, false)
	if (statErr == nil && status == "absent") || (statErr != nil && status == "read") {
		return nil, "stale"
	}
	if status != "read" && status != "absent" {
		return nil, status
	}
	for _, dir := range []string{fragments, journal} {
		names, err := in.Files.ReadDir(dir)
		if errors.Is(err, contract.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, failure(err)
		}
		slices.Sort(names)
		remaining, width, count := int64(128<<20), 0, 0
		if dir == journal {
			remaining = 16 << 20
		}
		for _, name := range names {
			if !in.Budget.Active() {
				return nil, "truncated"
			}
			if dir == journal {
				if !digits.MatchString(name) {
					continue
				}
				if len(name) > 10 || width != 0 && width != len(name) || status == "absent" {
					return nil, "invalid"
				}
				width = len(name)
			} else if strings.HasSuffix(name, ".md5sums") {
				continue
			} else if !listName.MatchString(name + ".list") {
				return nil, "invalid"
			}
			count++
			if dir == journal && count > 4096 || count > 50000 {
				return nil, "truncated"
			}
			file := dir + "/" + name
			info, err := in.Files.Stat(file)
			if err != nil {
				return nil, "unreadable"
			}
			if info.Size < 0 || info.Size > remaining {
				return nil, "truncated"
			}
			remaining -= info.Size
			status = db.load(in, file, min(info.Size, 1<<20), true, dir == journal)
			if status == "absent" {
				return nil, "stale"
			}
			if status != "read" {
				return nil, status
			}
		}
		after, err := in.Files.ReadDir(dir)
		if err != nil {
			return nil, "stale"
		}
		slices.Sort(after)
		if !slices.Equal(names, after) {
			return nil, "stale"
		}
		if dir == fragments && count == 0 && status == "absent" {
			return nil, "invalid"
		}
	}
	after, err := in.Files.Stat(statusFile)
	if statErr == nil {
		if err != nil || before.Ino != after.Ino || before.Dev != after.Dev || before.Size != after.Size || !before.ModTime.Equal(after.ModTime) {
			return nil, "stale"
		}
	} else if !errors.Is(err, contract.ErrNotExist) {
		return nil, "stale"
	}
	return db, status
}

func owned(in contract.Input, paths []string) ([]string, error) {
	if len(paths) > 50000 || !in.Budget.Reserve(256<<10+int64(len(paths))*256) {
		return nil, contract.ErrTooLarge
	}
	defer in.Budget.Release(256<<10 + int64(len(paths))*256)
	db, status := database(in)
	if status != "read" || db.skipped != 0 {
		return nil, contract.ErrUnreadable
	}
	wanted := map[string][]string{}
	for _, p := range paths {
		wanted[p] = append(wanted[p], p)
	}
	var matches []string
	for _, key := range db.order {
		p := db.installed[key]
		if p == nil || p.removed {
			continue
		}
		name := p.name
		if p.multi {
			name += ":" + p.arch
		}
		count := 0
		file := infoDir + "/" + name + ".list"
		if p.fragment {
			file = fragments + "/" + p.fragmentName + ".md5sums"
		}
		status := scanFile(in, file, 16<<20, func(line string) bool {
			if p.fragment {
				if len(line) <= 34 || line[32:34] != "  " || strings.Trim(line[:32], "0123456789abcdef") != "" {
					return false
				}
				line = "/" + line[34:]
			}
			if len(line) > 4096 || !strings.HasPrefix(line, "/") || strings.ContainsRune(line, 0) || strings.Contains(line, "/../") {
				return false
			}
			count++
			key := path.Clean(line)
			matches = append(matches, wanted[key]...)
			delete(wanted, key)
			return true
		})
		if status != "read" || count == 0 {
			return nil, contract.ErrUnreadable
		}
	}
	return matches, nil
}
