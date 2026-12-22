package programs

import (
	"path"
	"strconv"
	"testing"
)

const usrVendor = "/usr/lib/systemd/system"

func (v *fixture) dropIn(dir, name string) *entry {
	v.dirs[dir] = append(v.dirs[dir], name)
	e := v.add(dir+"/"+name, "qzmark")
	e.meta.IsDir = true
	return e
}

func TestMergedUsrDropIns(t *testing.T) {
	v, in := setup(t, false)
	for i := range 6 {
		base := "example" + strconv.Itoa(i)
		v.service(usrVendor, base, start+"/bin/qzmark")
		name := base + ".service.d"
		d := v.dropIn(usrVendor, name)
		v.dropIn(vendor, name).meta = d.meta
	}
	list, r := Find(in)
	if len(list) != 0 || r.Status != "partial" || r.Skipped != 6 {
		t.Fatal("six directories listed twice", r.Status, r.Skipped)
	}
	if len(v.stats) != 12 || len(v.opens) != 0 {
		t.Fatal("expected metadata only", len(v.stats), len(v.opens))
	}
}

func TestDropInProof(t *testing.T) {
	for _, mode := range []string{"alias", "other-name", "device", "inode", "unknown", "denied", "not-dir"} {
		t.Run(mode, func(t *testing.T) {
			v, in := setup(t, false)
			v.service(admin, "one", start+app)
			name := "one.service.d"
			first := v.dropIn(admin, name)
			if mode == "other-name" {
				name = "two.service.d"
				v.service(vendor, "two", start+app)
			}
			second := v.dropIn(vendor, name)
			second.meta = first.meta
			want := 2
			switch mode {
			case "alias", "other-name":
				want = 1
			case "device":
				second.meta.Dev++
			case "inode":
				second.meta.Ino++
			case "unknown":
				first.meta.Ino, second.meta.Ino = 0, 0
			case "denied":
				v.deny = vendor + "/" + name
			case "not-dir":
				second.meta.IsDir = false
			}
			list, r := Find(in)
			if r.Status != "partial" || r.Skipped != want || len(list) != 0 || len(v.opens) != 0 {
				t.Fatal("lost gap or exposed a shadowed unit", r.Status, r.Skipped, len(v.opens))
			}
		})
	}
}

func TestDropInScopeAndLimit(t *testing.T) {
	spec := Slot()
	matches := func(patterns []string, name string) bool {
		for _, pattern := range patterns {
			if ok, _ := path.Match(pattern, name); ok {
				return true
			}
		}
		return false
	}
	for _, dir := range spec.Dirs {
		for _, suffix := range []string{"/service.d", "/example.service.d"} {
			p := dir + suffix
			if !matches(spec.SideFiles, p) || matches(spec.Files, p) || matches(spec.Dirs, p) ||
				matches(spec.SideFiles, p+"/bait.conf") || matches(spec.SideFiles, dir+"/foo.timer.d") {
				t.Fatal("drop-in metadata scope")
			}
		}
	}
	v, in := setup(t, false)
	for i := range maxUnits {
		v.dropIn(admin, strconv.Itoa(i)+".service.d")
	}
	v.dropIn(admin, "service.d")
	v.service(vendor, "last", start+app)
	list, r := Find(in)
	if r.Status != "truncated" || r.Skipped != maxUnits+1 || len(v.stats) != maxUnits ||
		len(list) != 0 || len(v.opens) != 0 {
		t.Fatal("unbounded checks or lost global override", r.Status, r.Skipped, len(v.stats))
	}
}

func TestRejectedFileAliases(t *testing.T) {
	for _, mode := range []string{"oversize-unit", "oversize-program", "no-exec", "other-device", "close-error", "missing"} {
		t.Run(mode, func(t *testing.T) {
			v, in := setup(t, false)
			a := v.service(admin, "a", start+"/bin/demo")
			b := v.service(vendor, "b", start+"/usr/bin/demo")
			p := v.add("/usr/bin/demo", "abc")
			q := v.add("/bin/demo", "abc")
			p.meta.Mode = 0644
			q.meta = p.meta
			want, status := 1, "partial"
			switch mode {
			case "oversize-unit":
				a.meta.Size = maxUnit + 1
				b.meta = a.meta
				status = "truncated"
			case "oversize-program":
				p.meta.Size, q.meta.Size = maxProgram+1, maxProgram+1
				status = "truncated"
			case "other-device":
				q.meta.Dev++
				want = 2
			case "close-error":
				v.closed = "/bin/demo"
				want = 2
			case "missing":
				delete(v.files, "/bin/demo")
				delete(v.files, "/usr/bin/demo")
				want = 2
			}
			list, r := Find(in)
			if r.Status != status || r.Skipped != want || len(list) != 0 || v.dataOpens != 0 {
				t.Fatal("incorrect file gap", r.Status, r.Skipped)
			}
		})
	}
}
