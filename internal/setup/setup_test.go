package setup

import (
	"bytes"
	"strings"
	"testing"
)

func TestPreserveConfiguration(t *testing.T) {
	before := []byte(`{"private": { "nested" : 9007199254740993 }, "collect" : ["cms","tools"], "no_names":true}`)
	after, list, err := options(before, "-", "-")
	if err != nil || list || !bytes.Equal(before, after) {
		t.Fatal("changed on update")
	}
	after, list, err = options(before, "containers,tools", "false")
	want := strings.NewReplacer("cms", "containers", "true", "false").Replace(string(before))
	if err != nil || !list || string(after) != want {
		t.Fatal("lost unknown fields, order or names switch")
	}
	for _, s := range []string{"{}", `{"a":1}`} {
		b, list, err := options([]byte(s), "", "true")
		if err != nil || list || !bytes.Contains(b, []byte(`"collect":[],"no_names":true`)) {
			t.Fatal("empty selection")
		}
		if _, list, err := options([]byte(s), "-", "-"); err != nil || !list {
			t.Fatal("default selection")
		}
	}
}

func TestRefuseAmbiguous(t *testing.T) {
	for _, data := range []string{"", "[]", "{", `{"collect":null}`, `{"no_names":true,"NO_NAMES":false}`, `{"collect":["cms","cms"]}`, `{"collect":["bad"]}`} {
		if _, _, err := options([]byte(data), "-", "-"); err == nil {
			t.Fatal("accepted ambiguous selection")
		}
	}
	if _, _, err := options([]byte("{}"), "cms,unknown", "true"); err == nil {
		t.Fatal("accepted unknown family")
	}
}
