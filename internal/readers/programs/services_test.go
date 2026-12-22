package programs

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func TestServiceCommands(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		v, in := setup(t, hidden)
		for _, tc := range []struct{ dir, name, path, args, extra string }{
			{admin, "sshd", "/usr/sbin/sshd", " -D $OPTIONS", "EnvironmentFile=-/etc/default/qzmark"},
			{"/usr/lib/systemd/system", "nginx", "/usr/sbin/nginx", " -g 'daemon on; master_process on;'", "Type=forking"},
			{vendor, "postgresql@", "/usr/bin/pg_ctlcluster", " --skip-systemctl-redirect %i start", "Environment=PGDATA=/qzmark"},
			{vendor, "docker", "/usr/bin/dockerd", " -H fd:// --containerd=/run/qzmark.sock", "PassEnvironment=qzmark"},
			{"/usr/local/lib/systemd/system", "custom", "/bin/x", " --password=qzmark", "User=qzmark"},
			{admin, "tab", "/usr/local/bin/tool", "\t--config=/qzmark", "Environment=qzmark"},
		} {
			v.service(tc.dir, tc.name, "[Service]\n"+tc.extra+"\nExecStart=-"+tc.path+tc.args+"\n")
			v.add(tc.path, "abc")
		}
		list, r := Find(in)
		if len(list) != 6 || r.Status != "read" || r.Skipped != 0 {
			t.Fatal("lost literal executables", len(list), r.Status, r.Skipped)
		}
		in.Programs = list
		out := finalize(in, read(in).Unproven)
		for _, value := range []any{list, v.opens, out} {
			data, err := json.Marshal(value)
			if err != nil || bytes.Contains(data, []byte("qzmark")) || bytes.Contains(data, []byte("password")) {
				t.Fatal("argument or environment retained")
			}
		}
		if len(out.Components) != 6 || out.Status != "read" {
			t.Fatal("lost service")
		}
	}
}

func TestMaskedAndAliasedUnits(t *testing.T) {
	v, in := setup(t, false)
	v.service(admin, "masked", "")
	v.masked = admin + "/masked.service"
	v.service(vendor, "masked", start+"/shadowed")
	v.service(vendor, "other", start+app)
	v.add(app, "abc")
	list, r := Find(in)
	if len(list) != 1 || r.Status != "read" || r.Skipped != 0 || len(v.opens) != 3 {
		t.Fatal("masked unit was counted or shadowed unit used")
	}
	e := v.service("/usr/lib/systemd/system", "bad", start+"relative")
	v.dirs[vendor] = append(v.dirs[vendor], "alias.service")
	v.files[vendor+"/alias.service"] = e
	if _, r = Find(in); r.Status != "partial" || r.Skipped != 1 {
		t.Fatal("counted an alias twice")
	}
}

func TestResolvedPlaceIncludesCargo(t *testing.T) {
	data := audit(t, "{\"format\":2,\"packages\":[{\"name\":\"demo\",\"version\":\"1.0.0\",\"source\":\"crates.io\",\"root\":true}]}")
	for _, tc := range []struct{ path, place string }{
		{"/usr/bin/x", "system"}, {"/usr/local/bin/x", "local"}, {"/opt/bin/x", "opt"},
		{"/home/qzmark/bin/x", "person"}, {"/opt/person/bin/x", "person"}, {"/root/bin/x", "person"},
		{"/var/tmp/x", "tmp"}, {"/optical/x", "system"}, {"/tmp/x", "container"},
	} {
		v, in := setup(t, false)
		in.Homes = []string{"/opt/person"}
		if tc.place == "container" {
			in.Slot = identity.SlotKey(strings.Repeat("a", 64))
		}
		v.service(admin, "demo", start+"/bin/link")
		v.files["/bin/link"] = v.add(tc.path, data)
		out := finalize(in, candidates(t, in))
		if out.Status != "read" || len(out.Components) != 1 || len(out.Components[0].Components) != 1 {
			t.Fatal("missing nested component", tc.place)
		}
		for _, c := range []contract.Component{out.Components[0], out.Components[0].Components[0]} {
			if len(c.Properties) < 2 || c.Properties[1].Name != "secmon:install-place" || c.Properties[1].Value != tc.place {
				t.Fatal("wrong resolved install place", tc.place)
			}
		}
	}
}
