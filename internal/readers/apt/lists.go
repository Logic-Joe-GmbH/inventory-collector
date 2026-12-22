package apt

import (
	"compress/gzip"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const lists = "/var/lib/apt/lists"

type archive struct {
	source        contract.Source
	code          string
	architectures string
	components    string
	assigned      bool
	usable        bool
}

var (
	suiteName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
	series    = regexp.MustCompile(`^(old)*stable$|^testing$`)
	binary    = regexp.MustCompile(`^(.+)_([a-z0-9-]+)_binary-([a-z0-9-]+)_Packages(\.gz)?$`)
)

// Origin and Label are claims. Never copy a foreign free-text field (often
// a URL, a PPA owner or a mirror name) into the inventory.
func classify(os release, origin, label, suite, code string) (string, bool) {
	base := os.code
	if base == "" && os.id == "ubuntu" {
		base = os.ubuntu
	}
	switch origin {
	case "Ubuntu", "UbuntuESM", "UbuntuESMApps":
		if os.id != "ubuntu" || base == "" || code != base || os.ubuntu != "" && os.ubuntu != base || label != origin {
			return "other", false
		}
		if origin == "UbuntuESM" && (suite == base+"-infra-security" || suite == base+"-infra-updates") {
			return "pro_infra", true
		}
		if origin == "UbuntuESMApps" && (suite == base+"-apps-security" || suite == base+"-apps-updates") {
			return "pro_apps", true
		}
		if origin != "Ubuntu" {
			return "other", false
		}
	case "Debian":
		if os.id != "debian" || base == "" {
			return "other", false
		}
	default:
		return "other", true
	}
	for _, pocket := range []string{"release", "security", "updates", "backports"} {
		suffix := "-" + pocket
		if pocket == "release" {
			suffix = ""
		}
		if os.id == "ubuntu" && suite == base+suffix {
			return pocket, true
		}
		if os.id == "debian" && code == base+suffix && strings.HasSuffix(suite, suffix) {
			stem := strings.TrimSuffix(suite, suffix)
			want := "Debian"
			if pocket == "security" {
				want = "Debian-Security"
			} else if pocket == "backports" {
				want = "Debian Backports"
			}
			if (stem == base || series.MatchString(stem)) && label == want {
				return pocket, true
			}
		}
	}
	return "other", false
}

func parseDate(value string) (time.Time, bool) {
	for _, layout := range []string{"Mon, 2 Jan 2006 15:04:05 UTC", "Mon, 2 Jan 2006 15:04:05 GMT", "Mon, 2 Jan 2006 15:04:05 +0000"} {
		if date, err := time.ParseInLocation(layout, value, time.UTC); err == nil && date.Year() >= 1970 && date.Format("Mon") == value[:3] {
			return date, true
		}
	}
	return time.Time{}, false
}

func readHeader(in contract.Input, name string, os release) (*archive, bool, bool) {
	values := map[string]string{}
	signed, signature, end, started := false, false, false, false
	status := scanFile(in, lists+"/"+name, 4<<20, func(line string) bool {
		switch {
		case end:
			return line == ""
		case line == "-----BEGIN PGP SIGNED MESSAGE-----" && !started && !signed:
			signed = true
			return true
		case line == "-----BEGIN PGP SIGNATURE-----" && signed && !signature:
			signature = true
			return true
		case signature:
			end = line == "-----END PGP SIGNATURE-----"
			return true
		case line == "":
			return !started
		case line[0] == ' ' || line[0] == '\t':
			return started
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return false
		}
		started = started || key != "Hash"
		switch key {
		case "Origin", "Label", "Suite", "Codename", "Date", "Valid-Until", "Architectures", "Components":
			if _, twice := values[key]; twice || len(value) > 512 {
				return false
			}
			values[key] = strings.Clone(strings.TrimSpace(value))
		}
		return true
	})
	origin, suite, code := values["Origin"], values["Suite"], values["Codename"]
	if status != "read" || signed != end || origin == "" || values["Label"] == "" || !suiteName.MatchString(suite) || !suiteName.MatchString(code) {
		return nil, false, false
	}
	pocket, ok := classify(os, origin, values["Label"], suite, code)
	if pocket == "other" {
		origin, suite = "other", "other"
	}
	source := contract.Source{Origin: origin, Suite: suite, Pocket: pocket}
	date, valid := parseDate(values["Date"])
	source.Date = date
	ok = ok && valid && !date.After(in.Now)
	stale := (pocket == "security" || pocket == "updates") && in.Now.Sub(date) > 7*24*time.Hour
	if raw, set := values["Valid-Until"]; set {
		until, parsed := parseDate(raw)
		source.ValidUntil = until
		ok = ok && parsed && date.Before(until)
		stale = stale || !in.Now.Before(until)
	}
	return &archive{source: source, code: code, architectures: values["Architectures"], components: values["Components"]}, ok, stale
}

func (a *archive) matches(prefix, component, arch string) bool {
	if a == nil || !archForm.MatchString(arch) || !archForm.MatchString(component) {
		return false
	}
	if a.architectures != "" && !slices.Contains(strings.Fields(a.architectures), arch) {
		return false
	}
	// Debian-Security advertises updates/main but apt stores main.
	components := strings.Fields(a.components)
	if a.components != "" && !slices.Contains(components, component) {
		if a.source.Origin != "Debian" || a.source.Pocket != "security" || !slices.Contains(components, "updates/"+component) {
			return false
		}
	}
	if _, dist, ok := strings.Cut(prefix, "_dists_"); ok && dist != a.source.Suite && a.source.Pocket != "other" {
		return dist == a.code && (a.source.Origin == "Debian" || a.source.Pocket == "release")
	}
	return true
}

// Return true only if there are no indexes, for weak image-only evidence.
// Record coverage independently of matches: a complete index may contain
// no row for a particular installed package.
func inspectLists(in contract.Input, db *databaseState, os release, result *contract.Result) bool {
	names, err := in.Files.ReadDir(lists)
	if err != nil {
		return errors.Is(err, contract.ErrNotExist)
	}
	if len(names) > 4096 {
		return false
	}
	slices.Sort(names)
	headers := map[string]*archive{}
	var reported []*archive
	complete, stale := true, false
	for _, name := range names {
		if !in.Budget.Active() {
			return false
		}
		prefix, found := strings.CutSuffix(name, "_InRelease")
		if !found {
			prefix, found = strings.CutSuffix(name, "_Release")
		}
		if !found {
			continue
		}
		if len(headers) >= 128 || headers[prefix] != nil {
			return false
		}
		a, valid, expired := readHeader(in, name, os)
		if a == nil {
			complete = false
			continue
		}
		a.usable = valid
		headers[prefix] = a
		if !a.source.Date.IsZero() {
			reported = append(reported, a)
			result.Sources = append(result.Sources, a.source)
		}
		complete, stale = complete && valid, stale || expired
	}
	type coverage struct{ arch, component string }
	required := map[coverage]map[string]bool{}
	arches, indexes := map[string]bool{}, map[string]bool{}
	anyIndex := false
	for _, name := range names {
		if !strings.Contains(name, "_Packages") {
			continue
		}
		anyIndex = true
		match := binary.FindStringSubmatch(name)
		if match == nil || !in.Budget.Active() {
			complete = false
			continue
		}
		prefix, component, arch := match[1], match[2], match[3]
		a := headers[prefix]
		key := strings.TrimSuffix(name, ".gz")
		if !a.matches(prefix, component, arch) || !a.usable || indexes[key] || !index(in, db, name, arch, a.source) {
			complete = false
			continue
		}
		indexes[key], a.assigned = true, true
		switch a.source.Pocket {
		case "release", "security", "updates":
			k := coverage{arch, component}
			if required[k] == nil {
				required[k] = map[string]bool{}
			}
			if required[k][a.source.Pocket] {
				complete = false
			}
			required[k][a.source.Pocket] = true
			arches[arch] = true
		}
	}
	for _, a := range headers {
		complete = complete && a.assigned
	}
	for _, pockets := range required {
		complete = complete && len(pockets) == 3
	}
	for key, p := range db.installed {
		if p != nil && !p.removed && key.arch != "all" && !arches[key.arch] {
			complete = false
		}
	}
	if !complete || len(required) == 0 {
		return !anyIndex
	}
	if stale {
		result.Candidates = "stale"
		result.CandidateReasons = []string{"lists_stale"}
		return false
	}
	result.Candidates = "read"
	// Keep the literal Suite for local index paths. Only export the
	// Codename that classify matched to this Debian release and pocket.
	if result.Status == "read" {
		for i, a := range reported {
			if a.source.Origin == "Debian" && slices.Contains([]string{"release", "security", "updates"}, a.source.Pocket) {
				result.Sources[i].Suite = a.code
			}
		}
	}
	return false
}

func index(in contract.Input, db *databaseState, name, arch string, source contract.Source) bool {
	// Each index is provisional through EOF, gzip checksum and file close.
	// Only exact evidence survives unrelated gaps in other indexes.
	pending := map[*pkg]*pkg{}
	valid := false
	complete := true
	err := in.Files.WithFile(lists+"/"+name, contract.Limits{Read: (512 << 20) + 1, Memory: 1 << 20}, func(file contract.File) error {
		if file.Resolved() != lists+"/"+name {
			return nil
		}
		size := file.Info().Size
		if size < 1 || size > 512<<20 {
			return nil
		}
		var r io.Reader = file
		limit := size
		var gz *gzip.Reader
		if strings.HasSuffix(name, ".gz") {
			if size > 64<<20 {
				return nil
			}
			var err error
			gz, err = gzip.NewReader(file)
			if err != nil {
				return nil
			}
			r, limit = gz, min(512<<20, 100*size)
		}
		rows := 0
		line, flush := paragraphs(func(fields map[string]string) bool {
			rows++
			k := coordinate{fields["Package"], fields["Architecture"]}
			version := fields["Version"]
			if rows > 500000 {
				return false
			}
			if (k.arch != arch && k.arch != "all") || !nameForm.MatchString(k.name) || !validVersion(version) {
				complete = false
				return true
			}
			if p := db.installed[k]; p != nil && !p.removed {
				staged := pending[p]
				if staged == nil {
					copyOfPackage := *p
					staged = &copyOfPackage
					pending[p] = staged
				}
				staged.offer(version, source)
			}
			return true
		})
		valid = scan(in, r, limit, line) == "read" && flush() && rows != 0
		if gz != nil && gz.Close() != nil {
			valid = false
		}
		return nil
	})
	if err != nil || !valid {
		return false
	}
	for p, staged := range pending {
		if !in.Budget.Active() {
			return false
		}
		*p = *staged
	}
	return complete
}

func (p *pkg) offer(version string, source contract.Source) {
	foreign := source.Pocket == "other" || source.Pocket == "backports"
	p.foreign = p.foreign || foreign
	if version == p.version {
		if foreign {
			p.foreignExact = true
		} else {
			p.exact = source.Origin
		}
	}
	if p.uncomparable || !candidateForm.MatchString(version) || !candidateForm.MatchString(p.version) {
		p.uncomparable = true
		p.best = ""
		return
	}
	if p.best == "" || CompareDebVersions(version, p.best) > 0 {
		p.best, p.pocket, p.bestOrigin = version, source.Pocket, source.Origin
	}
}
