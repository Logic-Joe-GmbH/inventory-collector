package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestImageNames(t *testing.T) {
	for _, tt := range []struct{ raw, scope string }{
		{"ba17ba17ba17", "unnamed"},
		{"a", "unnamed"},
		{"aaAA", "unnamed"},
		{"sha256:aaa", "unnamed"},
		{"ab", "local"},
		{"sha256:BA17BA17BA17", "unnamed"},
		{"sha256:ba17ba17ba17abcdef", "unnamed"},
		{sha, "unnamed"},
		{"demo:1", "local"},
		{"127.0.0.1:5000/repo:tag", "local"},
		{"docker.io:443/repo:tag", "local"},
		{"private.example/repo", "local"},
		{"ghcr.io/demo/repo:tag@" + sha, "registry"},
		{"docker.io/library/demo", "registry"},
	} {
		body := strings.Replace(list(row("1", "")), "demo:1", tt.raw, 1)
		s := check(t, twice(body, img("")), true, listGET, imageGET, listGET)
		c := s.Instances[0]
		want := tt.raw
		if tt.scope == "unnamed" {
			want = ""
		}
		if c.ImageScope != tt.scope || c.Image != want || c.ImageID != sha {
			t.Error("unexpected image name or scope")
		}
	}
	for _, v := range []string{"localhost:0/repo", "host:65536/repo", "user:BAIT@host/repo"} {
		body := strings.Replace(list(row("1", "")), "demo:1", v, 1)
		check(t, []response{reply(body)}, false, listGET)
	}
}

func TestWorkingDir(t *testing.T) {
	label := func(dir string) string { return fmt.Sprintf("%q:%q", compose+"project.working_dir", dir) }
	safe := "/opt/BAIT"
	for _, tt := range []struct {
		dir, inherited string
		verified       bool
	}{
		{safe, "", true},
		{"/opt/Prüfung", "", true},
		{"/srv", "", false},
		{"/srv/project", "", false},
		{"/srv2/project", "", true},
		{"/" + strings.Repeat("x", 4095), "", true},
		{safe, label("/other"), false},
		{"relative/BAIT", "", false},
		{"/home/BAIT/project", "", false},
		{"/var/home/BAIT", "", false},
		{"/root/BAIT", "", false},
		{"/tmp/BAIT", "", false},
		{"/var/tmp/BAIT", "", false},
		{"/run/media/BAIT", "", false},
		{"/opt/../home/BAIT", "", false},
		{"/media/BAIT", "", false},
	} {
		d, _ := fake(t, twice(list(row("1", pair+","+label(tt.dir))), img(tt.inherited)))
		s, out := execute(t, d, true)
		c := s.Instances[0]
		if strings.Contains(out, "BAIT") || c.NameVerified != tt.verified || c.Slot != (identity{Kind: "compose", Project: "cb", Role: "web"}) {
			t.Error("directory leaked or changed identity")
		}
	}
	long := label("/" + strings.Repeat("x", 4096))
	check(t, []response{reply(list(row("1", long)))}, false, listGET)
	check(t, []response{reply(list(row("1", pair))), reply(img(long))}, false, listGET, imageGET)
	body := list(row("1", pair+","+label("/home/BAIT")+`,"coolify.applicationUuid":"App","coolify.pullRequestId":"0"`))
	s := check(t, twice(body, img(label(safe))), true, listGET, imageGET, listGET)
	if !s.Instances[0].NameVerified || s.Instances[0].Slot.Kind != "application" {
		t.Fatal("Coolify identity depends on directory")
	}
}
