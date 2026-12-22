package programs

import (
	"bytes"
	"compress/zlib"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func candidates(t *testing.T, in contract.Input) []contract.UnprovenComponent {
	t.Helper()
	var search contract.Result
	in.Programs, search = Slot().Find(in)
	got := Slot().Read(in)
	if search.Status != "read" || got.Status != "read" || len(got.Components) != 0 || len(got.Unproven) == 0 {
		t.Fatal("candidate stage", search.Status, got.Status)
	}
	return got.Unproven
}

func TestMergedUsrAndUnclearOwnership(t *testing.T) {
	v, in := setup(t, false)
	v.service(admin, "one", start+"-/bin/demo")
	v.service(vendor, "two", start+"/usr/bin/demo")
	v.service(vendor, "three", start+"/bin/demo")
	v.files["/bin/demo"] = v.add("/usr/bin/demo", "abc")
	pending := candidates(t, in)
	if len(pending) != 1 || pending[0].Paths[0] != "/bin/demo" || pending[0].Paths[len(pending[0].Paths)-1] != "/usr/bin/demo" {
		t.Fatal("merged /usr identity")
	}
	if v.checksums != 0 || v.dataOpens != 0 || len(pending[0].Component.Hashes) != 0 {
		t.Fatal("read before ownership")
	}
	// The registry withholds an owned or inconclusive candidate. Finalize
	// must not fall back to the original search result.
	in.Programs, _ = Find(in)
	if r := Slot().Finalize(in, nil); len(r.Components) != 0 || v.checksums != 0 || v.dataOpens != 0 {
		t.Fatal("unapproved candidate")
	}
	got := Slot().Finalize(in, pending)
	if got.Status != "read" || len(got.Components) != 1 || v.checksums != 1 || v.remaining != 256<<20-3 {
		t.Fatal("duplicate reads")
	}
}

//go:embed testdata/program.golden
var golden string

func TestGoldenAndBait(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		for _, container := range []bool{false, true} {
			v, in := setup(t, hidden)
			if container {
				in.Slot = identity.SlotKey(strings.Repeat("a", 64))
			}
			v.service(admin, "unitqzmark", "[Unit]\nDescription=qzmark\n"+start+app+"\nUser=qzmark\nExecStartPre=/qzmark\n")
			v.service(vendor, "argument", start+app+" --password=qzmark")
			v.service(vendor, "environment", "[Service]\nEnvironment=PASSWORD=qzmark\nExecStart="+app)
			v.service(vendor, "placeholder", start+"/bin/qzmark-%i")
			v.add(app, "abc")
			var search contract.Result
			in.Programs, search = Find(in)
			got := read(in)
			if search.Status != "partial" || search.Skipped != 1 || len(got.Unproven) != 1 {
				t.Fatal("search gaps")
			}
			out := finalize(in, got.Unproven)
			exported, err := json.Marshal([]contract.Result{search, got, out})
			if err != nil || bytes.Contains(exported, []byte("qzmark")) || bytes.Contains(exported, []byte("/opt/")) {
				t.Fatal("non-public field escaped")
			}
			if len(out.Components) != 1 || out.Status != "read" {
				t.Fatal("unexpected output")
			}
			label := "daemon"
			if hidden {
				label = "program"
			}
			key, _ := in.Names.Instance("programs", in.Slot, app)
			place := "opt"
			if container {
				place = "container"
			}
			want := strings.NewReplacer("INSTANCE", string(key), "LABEL", label, "PLACE", place).Replace(strings.TrimSpace(golden))
			data, err := json.Marshal(out.Components[0])
			if err != nil || string(data) != want {
				t.Fatal("component golden mismatch")
			}
		}
	}
}

func TestSensitiveAliases(t *testing.T) {
	for _, p := range []string{"/home/qzmark/daemon", "/root/daemon", "/opt/person/daemon", "/tmp/daemon", "/media/qzmark/daemon", "/srv/qzmark/daemon"} {
		v, in := setup(t, false)
		v.service(admin, "one", start+app)
		v.service(admin, "two", start+p)
		v.files[p] = v.add(app, "abc")
		out := finalize(in, candidates(t, in))
		if len(out.Components) != 1 || out.Components[0].Name != "program" {
			t.Fatal("sensitive source restored a label")
		}
	}
}

func TestNoStaleChecksumCache(t *testing.T) {
	v, in := setup(t, false)
	v.service(admin, "demo", start+app)
	e := v.add(app, "abc")
	first := finalize(in, candidates(t, in))
	e.data = "def" // same device, inode, size and mtime, no trusted ctime
	second := finalize(in, candidates(t, in))
	if v.checksums != 2 || first.Components[0].Hashes[0] == second.Components[0].Hashes[0] {
		t.Fatal("stale digest")
	}
}

func TestChecksumBudget(t *testing.T) {
	for _, remaining := range []int64{0, 2, 3, 4} {
		v, in := setup(t, false)
		v.service(admin, "large", start+app)
		v.service(admin, "small", start+"/bin/other")
		v.add(app, "abc")
		v.add("/bin/other", "x")
		v.remaining = remaining
		out := finalize(in, candidates(t, in))
		if len(out.Components) != 2 {
			t.Fatal("lost file at checksum limit")
		}
		used := int64(0)
		missed := 0
		for i, size := range []int64{3, 1} {
			if size > remaining-used {
				missed++
				if len(out.Components[i].Hashes) != 0 {
					t.Fatal("partial hash")
				}
			} else {
				used += size
				if len(out.Components[i].Hashes) != 1 {
					t.Fatal("missing hash")
				}
			}
		}
		if out.Skipped != missed || v.remaining != remaining-used || (missed > 0) != (out.Status == "truncated") {
			t.Fatal("budget accounting")
		}
	}
	v, in := setup(t, false)
	v.service(admin, "demo", start+app)
	v.add(app, "abc")
	v.race = true
	out := finalize(in, candidates(t, in))
	if out.Status != "truncated" || out.Skipped != 1 || len(out.Components) != 1 || len(out.Components[0].Hashes) != 0 {
		t.Fatal("rejected reservation")
	}
}

func TestRecheckAndClose(t *testing.T) {
	for _, which := range []string{"device", "inode", "path", "size", "short", "close", "hash close"} {
		t.Run(which, func(t *testing.T) {
			v, in := setup(t, false)
			v.service(admin, "demo", start+app)
			e := v.add(app, "abc")
			list := candidates(t, in)
			status := "partial"
			switch which {
			case "device":
				e.meta.Dev++
			case "inode":
				e.meta.Ino++
			case "path":
				e.resolved = "/bin/other"
			case "size":
				e.meta.Size, status = 512<<20+1, "truncated"
			case "short":
				e.data = "ab"
			case "close":
				v.closed = app
			case "hash close":
				v.badHash = true
			}
			out := finalize(in, list)
			if out.Status != status || out.Skipped != 1 || len(out.Components) != 0 {
				t.Fatal("unverified output", out.Status, out.Skipped)
			}
		})
	}
}

// Synthetic ELF64: null section, string table and .dep-v0.
func audit(t *testing.T, data string) string {
	t.Helper()
	var payload bytes.Buffer
	w := zlib.NewWriter(&payload)
	if _, err := w.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	h := make([]byte, 288)
	copy(h, "\x7fELF\x02\x01\x01")
	order := binary.LittleEndian
	order.PutUint64(h[40:], 64)
	order.PutUint16(h[58:], 64)
	order.PutUint16(h[60:], 3)
	order.PutUint16(h[62:], 1)
	order.PutUint32(h[132:], 3)
	order.PutUint64(h[152:], 256)
	order.PutUint64(h[160:], 32)
	copy(h[256:], "\x00.dep-v0\x00")
	order.PutUint32(h[192:], 1)
	order.PutUint32(h[196:], 1)
	order.PutUint64(h[216:], 288)
	order.PutUint64(h[224:], uint64(payload.Len()))
	return string(h) + payload.String()
}

func TestCargoEvidence(t *testing.T) {
	const manifest = "{\"format\":2,\"packages\":[{\"name\":\"demo\",\"version\":\"1.0.0\",\"source\":\"crates.io\"}," +
		"{\"name\":\"ripgrep\",\"version\":\"1.0.0\",\"source\":\"crates.io\"}," +
		"{\"name\":\"ripgrep\",\"version\":\"2.0.0\",\"source\":\"registry\"}," +
		"{\"name\":\"qzmark\",\"version\":\"1.0.0\",\"source\":\"local\",\"root\":true}]}"
	data := audit(t, manifest)
	for _, hidden := range []bool{false, true} {
		for _, blob := range []string{data, "\x7fELF", data[:len(data)-1], audit(t, ""), audit(t, strings.Repeat("x", 1<<20)),
			strings.Replace(data, ".dep-v0", ".dep-v9", 1), audit(t, strings.Replace(manifest, ":2", ":9", 1))} {
			v, in := setup(t, hidden)
			v.service(admin, "demo", start+app)
			v.add(app, blob)
			out := finalize(in, candidates(t, in))
			exported, err := json.Marshal(out)
			if err != nil || bytes.Contains(exported, []byte("qzmark")) || len(out.Components) != 1 {
				t.Fatal("cargo output")
			}
			children := out.Components[0].Components
			if blob == data {
				wantName, wantPURL := "demo", "pkg:cargo/demo@1.0.0"
				if hidden {
					wantName, wantPURL = "private", ""
				}
				if out.Status != "read" || len(children) != 4 || children[0].Name != wantName ||
					children[0].Purl != wantPURL || children[0].Version != "1.0.0" || children[1].Name != "private" ||
					children[2].Name != "ripgrep" || children[2].Purl != "pkg:cargo/ripgrep@1.0.0" {
					t.Fatal("missing cargo data")
				}
				if c := children[3]; c.Name != "private" || c.Purl != "" || c.Version != "" ||
					strings.Contains(c.BOMRef, "ripgrep") || strings.Contains(c.BOMRef, "@") {
					t.Fatal("ambiguous registry treated as crates.io")
				}
			} else if out.Status == "read" || out.Skipped == 0 || len(children) != 0 {
				t.Fatal("unverified cargo data")
			}
		}
	}
}
