package java

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Retained instance key, map entry and (at most) one verdict per archive.
const treeCost = 256

type scan struct {
	in       contract.Input
	result   contract.Result
	left     int64
	inflated uint64
	refs     map[string]bool
	seen     map[[2]uint64]bool
	tree     *contract.JavaTree
}

func read(in contract.Input) contract.Result {
	s := scan{in: in, left: maxRead, result: contract.Result{Status: "read"},
		refs: make(map[string]bool), seen: make(map[[2]uint64]bool)}
	if in.Slot == identity.Host {
		s.result.JavaTrees = make(contract.JavaTrees)
	}
	if in.Application != "" {
		s.folder(in.Application)
	} else {
		s.tomcat()
	}
	if !in.Budget.Active() {
		return contract.Result{Status: "truncated", Skipped: 1}
	}
	if s.result.Status == "unsupported" && len(s.result.Components) > 0 {
		s.result.Status = "partial"
	}
	if s.result.Skipped == 0 {
		s.result.JavaTrees = nil
	}
	return s.result
}

func (s *scan) tomcat() {
	for _, base := range []string{"/opt", "/var/lib"} {
		for _, name := range s.list(base) {
			if !s.in.Budget.Active() {
				return
			}
			if base == "/opt" || strings.HasPrefix(name, "tomcat") {
				s.folder(path.Join(base, name, "webapps"))
			}
		}
	}
}

func (s *scan) gap(err error) {
	s.result.JavaTrees = nil
	s.recordGap(err)
}

func (s *scan) coordinateGap(err error) {
	if s.result.JavaTrees != nil {
		s.tree.Skipped++
		if err == nil {
			s.tree.Reason = "identity_unknown"
		}
	}
	s.recordGap(err)
}

func (s *scan) recordGap(err error) {
	if errors.Is(err, contract.ErrMasked) {
		return
	}
	s.result.Skipped++
	switch {
	case errors.Is(err, limit), errors.Is(err, contract.ErrTooLarge), errors.Is(err, contract.ErrBudget):
		s.result.Status = "truncated"
	case s.result.Status == "truncated":
	case errors.Is(err, zip.ErrFormat) && s.result.Status != "partial":
		s.result.Status = "unsupported"
	default:
		s.result.Status = "partial"
	}
}

func (s *scan) list(dir string) []string {
	names, err := s.in.Files.ReadDir(dir)
	if err != nil && !errors.Is(err, contract.ErrNotExist) {
		s.gap(err)
	}
	return names
}

func archive(name string) bool {
	switch path.Ext(name) {
	case ".jar", ".war", ".ear":
		return true
	}
	return false
}

func (s *scan) folder(dir string) {
	names := s.list(dir)
	// A launcher may share an inode with an earlier ordinary JAR. Verify
	// its manifest in the launcher role before deduplicating the aliases.
	const runner = "quarkus-run.jar"
	if dir == s.in.Application && slices.Contains(names, runner) && s.in.Budget.Active() {
		if layout := s.file(path.Join(dir, runner), launcher); layout != nil {
			s.quarkus(dir, layout)
		}
	}
	for _, name := range names {
		if !s.in.Budget.Active() {
			return
		}
		if !archive(name) || dir == s.in.Application && name == runner {
			continue
		}
		s.file(path.Join(dir, name), ordinary)
	}
}

// Commit components and any permission to inspect the fast-jar layout only
// after the guarded file has been verified on close.
func (s *scan) file(file string, role archiveRole) *fastJar {
	before := len(s.result.Components)
	var layout *fastJar
	limits := contract.Limits{Read: maxRead, Memory: 17 << 20}
	err := s.in.Files.WithFile(file, limits, func(f contract.File) error {
		// Check every alias, even if its inode was already inspected.
		// A role mismatch is local; returning an error rejects the view.
		if role != ordinary && !role.accepts(s.in.Application, f.Resolved()) {
			s.gap(contract.ErrDenied)
			return nil
		}
		info := f.Info()
		id := [2]uint64{info.Dev, info.Ino}
		if info.Ino == 0 || info.Size < 0 {
			return contract.ErrUnreadable
		}
		if s.seen[id] {
			s.result.JavaTrees = nil
			return nil
		}
		if info.Size > maxRead || !s.in.Budget.Reserve(80) {
			s.gap(limit)
			return nil
		}
		s.seen[id] = true
		a, err := Open(f, s.in.Budget, &s.left)
		if err != nil {
			s.gap(err)
			return nil
		}
		defer a.Close()
		layout = s.inspect(a, f.Resolved(), nil, role)
		return nil
	})
	if err != nil {
		s.result.JavaTrees = nil
		s.result.Components = s.result.Components[:before]
		if role != ordinary || !errors.Is(err, contract.ErrNotExist) {
			s.gap(err)
		}
		return nil
	}
	return layout
}

func (s *scan) unpack(src io.ReaderAt, size int64, outer string, chain []string, all *totals) {
	a, err := openIndex(src, size, s.in.Budget, all, len(chain))
	if err != nil {
		s.gap(err)
		return
	}
	defer a.Close()
	s.inspect(a, outer, chain, ordinary)
}

func (s *scan) inspect(a *Archive, outer string, chain []string, role archiveRole) *fastJar {
	key, err := s.in.Names.Instance("java", s.in.Slot, outer, chain...)
	if err != nil {
		s.gap(err)
		return nil
	}
	if trees := s.result.JavaTrees; trees != nil {
		// Never infer a parent from a component reference. Only this call
		// stack knows which outer file owns an embedded address.
		switch {
		case trees[key] != nil || len(trees) >= 10000:
			s.result.JavaTrees = nil
		case !s.in.Budget.Reserve(treeCost):
			s.gap(limit)
			return nil
		default:
			if len(chain) == 0 {
				s.tree = &contract.JavaTree{Root: key}
			}
			trees[key] = s.tree
		}
	}
	for range a.invalid {
		s.gap(zip.ErrFormat)
	}
	outermost := len(chain) == 0 && role != dependency
	var poms []pomEntry
	defer func() { s.in.Budget.Release(int64(len(poms)) * pomCost) }()
	var hint []byte
	pomCount := 0
	found := false
	for _, f := range a.files {
		if !s.in.Budget.Active() {
			s.gap(limit)
			return nil
		}
		name := f.Name
		pom, _ := path.Match("META-INF/maven/*/*/pom.properties", name)
		if pom {
			pomCount++
		}
		if !archive(name) && !pom && name != "META-INF/MANIFEST.MF" {
			continue
		}
		// Bound work across the whole application before inflating a member.
		// Stored JARs only expose slices, so they spend no inflation budget.
		if f.Method == zip.Deflate {
			if f.UncompressedSize64 > maxRead-s.inflated {
				s.gap(limit)
				found = true
				continue
			}
			s.inflated += f.UncompressedSize64
		}
		switch {
		case archive(name):
			found = true
			err = a.nested(name, func(src io.ReaderAt, size int64, all *totals) {
				s.unpack(src, size, outer, append(chain, name), all)
			})
		case pom:
			found = true
			err = a.read(name, maxMetadata, func(data []byte) {
				entry, ok := parsePom(data)
				if !ok {
					s.gap(zip.ErrFormat)
					return
				}
				entry.canonical = name == "META-INF/maven/"+entry.group+"/"+entry.name+"/pom.properties"
				if role == dependency && !entry.canonical {
					s.gap(zip.ErrFormat)
					return
				}
				if !s.in.Budget.Reserve(pomCost) {
					s.gap(limit)
					return
				}
				// Do not retain the entire properties file for three short values.
				entry.group = strings.Clone(entry.group)
				entry.name = strings.Clone(entry.name)
				entry.ver = strings.Clone(entry.ver)
				poms = append(poms, entry)
			})
		default:
			err = a.read(name, maxMetadata, func(data []byte) {
				hint = bytes.Clone(data)
			})
		}
		if err != nil {
			s.gap(err)
		}
	}
	if pomCount > 0 {
		s.coordinates(key, path.Base(outer), poms, pomCount, outermost, a.Valid())
	}
	if role == launcher {
		fields := mainAttributes(hint)
		if a.Valid() && fields["main-class"] == "io.quarkus.bootstrap.runner.QuarkusEntryPoint" {
			return &fastJar{classPath: fields["class-path"]}
		}
		s.gap(contract.ErrUnreadable)
	}
	if !found {
		if len(hint) == 0 {
			s.gap(limit) // no filename fallback
		} else {
			filename := outer
			if len(chain) > 0 {
				filename = chain[len(chain)-1]
			}
			name, group, ver := manifest(path.Base(filename), hint)
			s.component(key, group, name, ver, outermost, group == "")
		}
	}
	return nil
}

var version = regexp.MustCompile("^[0-9][0-9A-Za-z._-]{0,99}$")

func (s *scan) component(key identity.InstanceKey, group, name, ver string, outer, hint bool) {
	coordinate, err := s.in.Names.Maven(key, group, name, outer)
	if err != nil || !version.MatchString(ver) || !hint && group == "" {
		s.coordinateGap(zip.ErrFormat)
		return
	}
	ref := "java_archives:" + string(key) + "/" + group + "/" + name + "@" + ver
	if coordinate.PublicName == "" {
		group, name = "", "private"
		ref = "java_archives:" + string(key) + "/" + string(coordinate.Key) + "@" + ver
	}
	if s.refs[ref] || !s.in.Budget.Reserve(2048) {
		s.gap(limit)
		return
	}
	s.refs[ref] = true
	c := contract.Component{
		Type: "library", Group: group, Name: name, Version: ver, BOMRef: ref,
		Properties: []contract.Property{{Name: "secmon:instance-key", Value: string(key)}},
	}
	if !hint && coordinate.PublicName != "" {
		c.Purl = "pkg:maven/" + group + "/" + name + "@" + ver
	} else if hint {
		s.coordinateGap(zip.ErrFormat) // a hint cannot prove package coverage
	}
	s.result.Components = append(s.result.Components, c)
}
