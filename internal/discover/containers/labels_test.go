package containers

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

func TestNamesAndVotes(t *testing.T) {
	v, l := setup(5)
	for i := range l.Instances {
		c := &l.Instances[i]
		c.Verified = true
		c.Identity = placement{Kind: "compose", Project: "demo", Role: "web"}
		c.Image = "ghcr.io/demo/web:2"
		c.Scope = "registry"
	}
	l.Instances[1].Image = "ghcr.io/demo/web:1"
	l.Instances[3].Identity = placement{Kind: "application", UUID: "demo-App", Role: "worker", Preview: "42"}
	l.Instances[4].Identity = placement{Kind: "identity_unknown", Reason: "unproven"}
	l.Instances[4].Verified = false
	v.write(l)
	open := v.collect().List
	if open.Status != "read" || len(*open.Slots) != 2 || (*open.Unassigned)[0].ImageLabel != "ghcr.io/demo/web:2" {
		t.Fatal("missing image label")
	}
	for _, s := range *open.Slots {
		if s.ImageLabel != "ghcr.io/demo/web:2" || s.Count == 3 && s.Name != "demo/web" || s.Count == 1 && s.Name != "demo-App/worker" {
			t.Error("unverified service or wrong majority")
		}
	}
	v.in.Names, _ = identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{NoNames: true})
	closed := v.collect().List
	b, _ := json.Marshal(closed)
	for _, token := range []string{"demo", "ghcr.io", "worker", "\"name\":", "\"image\":"} {
		if bytes.Contains(b, []byte(token)) {
			t.Error("label in no_names")
		}
	}
	for i, s := range *closed.Slots {
		if s.Key != (*open.Slots)[i].Key || s.Count != (*open.Slots)[i].Count || s.Images[0] != (*open.Slots)[i].Images[0] {
			t.Error("label changed identity")
		}
	}
	v, l = setup(2)
	l.Instances[0].Verified = true
	l.Instances[0].Image = "demo:2"
	l.Instances[1].Image = "demo:1"
	v.write(l)
	s := (*v.collect().List.Slots)[0]
	if s.Name != "" || s.ImageLabel != "demo:1" {
		t.Error("unverified copy or lexical tie")
	}
}

func TestImageBaits(t *testing.T) {
	for _, off := range []bool{false, true} {
		v, l := setup(2)
		v.in.Names, _ = identity.New(bytes.Repeat([]byte{1}, 32), identity.Options{NoNames: off})
		l.Instances[1].Identity = placement{Kind: "identity_unknown", Reason: "unproven"}
		for _, ref := range []string{"bait:1234/demo:1", "127.0.0.1/demo", "bait.internal/demo",
			"demo:BAIT", "demo@" + l.Instances[0].ImageID, strings.Repeat("x", 201), "user:secret@bait/demo", "demo:" + strings.Repeat("a", 12)} {
			for i := range l.Instances {
				l.Instances[i].Image = ref
			}
			v.write(l)
			r := v.collect()
			if r.List.Slots != nil && ((*r.List.Slots)[0].ImageLabel != "" || (*r.List.Unassigned)[0].ImageLabel != "") {
				t.Fatal("private image")
			}
		}
	}
}
