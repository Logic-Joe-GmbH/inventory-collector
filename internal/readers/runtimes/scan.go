package runtimes

import (
	"errors"
	"io"
	"path"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

const headerLimit = 8 << 10

type scan struct {
	in     contract.Input
	result contract.Result
	seen   map[[2]uint64]int
	refs   map[string]bool
}

func read(in contract.Input) contract.Result {
	s := scan{in: in, result: contract.Result{Status: "read"}, seen: make(map[[2]uint64]int), refs: make(map[string]bool)}
	s.system("/usr/local")
	for _, dir := range []string{"/usr/local", "/usr/lib/jvm", "/opt"} {
		for _, name := range s.list(dir) {
			if !in.Budget.Active() {
				return contract.Result{Status: "truncated", Skipped: 1}
			}
			prefix := path.Join(dir, name)
			s.probe(prefix+"/release", "jdk")
			if dir == "/opt" {
				s.system(prefix)
				for _, child := range s.list(prefix) {
					if child == "release" || !in.Budget.Active() {
						continue
					}
					sub := path.Join(prefix, child)
					if sub == "/opt/java/openjdk" {
						s.probe(sub+"/release", "jdk")
					}
					s.system(sub)
				}
			}
		}
	}
	for _, home := range in.Homes {
		if !in.Budget.Active() {
			return contract.Result{Status: "truncated", Skipped: 1}
		}
		nvm := home + "/.nvm/versions/node"
		for _, name := range s.list(nvm) {
			s.probe(path.Join(nvm, name, "include/node/node_version.h"), "nodejs")
		}
		pyenv := home + "/.pyenv/versions"
		for _, name := range s.list(pyenv) {
			s.python(path.Join(pyenv, name))
		}
	}
	if !in.Budget.Active() {
		return contract.Result{Status: "truncated", Skipped: 1}
	}
	if len(s.result.Unproven) > 0 && s.result.Status == "unsupported" {
		s.result.Status = "partial"
	}
	return s.result
}

func (s *scan) system(prefix string) {
	s.probe(prefix+"/include/php/main/php_version.h", "php")
	s.probe(prefix+"/include/node/node_version.h", "nodejs")
	s.python(prefix)
}

func (s *scan) python(prefix string) {
	dir := prefix + "/include"
	for _, name := range s.list(dir) {
		if strings.HasPrefix(name, "python3.") {
			s.probe(path.Join(dir, name, "patchlevel.h"), "python")
		}
	}
}

func (s *scan) gap(status string) {
	s.result.Skipped++
	if s.result.Status == "read" || status == "truncated" ||
		(s.result.Status == "unsupported" && status == "partial") {
		s.result.Status = status
	}
}

func (s *scan) failed(err error) {
	switch {
	case errors.Is(err, contract.ErrNotExist), errors.Is(err, contract.ErrMasked):
	case errors.Is(err, contract.ErrTooLarge), errors.Is(err, contract.ErrBudget):
		s.gap("truncated")
	default:
		s.gap("partial")
	}
}

func (s *scan) list(dir string) []string {
	if !s.in.Budget.Active() {
		return nil
	}
	names, err := s.in.Files.ReadDir(dir)
	if err != nil {
		s.failed(err)
	}
	return names
}

// Do not publish even a valid header before close and the subsequent
// register-wide dpkg/APK/RPM ownership check. Collapse JVM aliases by inode.
func (s *scan) probe(file, kind string) {
	if !s.in.Budget.Active() {
		return
	}
	var candidate contract.UnprovenComponent
	var value product
	var tooLong bool
	err := s.in.Files.WithFile(file, contract.Limits{Read: headerLimit, Memory: 8 * headerLimit}, func(f contract.File) error {
		info := f.Info()
		candidate.Device, candidate.Inode = info.Dev, info.Ino
		candidate.Paths = []string{file, f.Resolved()}
		if info.Size < 0 {
			return contract.ErrUnreadable
		}
		tooLong = info.Size > headerLimit
		data := make([]byte, min(info.Size, headerLimit))
		if _, err := io.ReadFull(f, data); err != nil {
			return err
		}
		text := string(data)
		if tooLong {
			text = text[:strings.LastIndexByte(text, '\n')+1]
		}
		value = parse(kind, text)
		return nil
	})
	if err != nil {
		s.failed(err)
		return
	}
	if tooLong {
		s.gap("truncated")
	}
	if value.name == "" {
		if !tooLong {
			s.gap("unsupported")
		}
		return
	}
	key := [2]uint64{candidate.Device, candidate.Inode}
	if candidate.Inode == 0 || !s.in.Budget.Reserve(int64(2048+len(file)+len(candidate.Paths[1]))) {
		s.gap("truncated")
		return
	}
	if _, ok := s.seen[key]; ok {
		return
	}
	prefix := path.Dir(candidate.Paths[1])
	switch kind {
	case "python", "nodejs":
		prefix = path.Dir(path.Dir(prefix))
	case "php":
		prefix = path.Dir(path.Dir(path.Dir(prefix)))
	}
	instance, err := s.in.Names.Instance("runtimes", s.in.Slot, prefix)
	if err != nil {
		s.gap("partial")
		return
	}
	ref := "runtimes/" + string(instance) + "/" + value.name
	if s.refs[ref] {
		s.gap("partial")
		return
	}
	s.refs[ref] = true
	candidate.Component = contract.Component{
		Type: "application", BOMRef: ref, Name: value.name, Version: value.version,
		Properties: []contract.Property{
			{Name: "secmon:instance-key", Value: string(instance)},
			{Name: "secmon:install-place", Value: s.in.InstallPlace(candidate.Paths[1])},
		},
	}
	s.seen[key] = len(s.result.Unproven)
	s.result.Unproven = append(s.result.Unproven, candidate)
	s.result.Owners = append(s.result.Owners, contract.Ownership{
		Device: candidate.Device, Inode: candidate.Inode, Instance: instance,
	})
	binary := kind
	switch kind {
	case "php":
		s.owner(prefix+"/sbin/php-fpm", instance)
	case "jdk":
		binary = "java"
	case "nodejs":
		binary = "node"
	case "python":
		binary = "python3"
	}
	s.owner(prefix+"/bin/"+binary, instance)
}

func (s *scan) owner(file string, instance identity.InstanceKey) {
	info, err := s.in.Files.Stat(file)
	if err != nil {
		s.failed(err)
	} else if info.Ino != 0 && info.Mode.IsRegular() {
		s.result.Owners = append(s.result.Owners, contract.Ownership{
			Device: info.Dev, Inode: info.Ino, Instance: instance,
		})
	} else {
		s.gap("partial")
	}
}
