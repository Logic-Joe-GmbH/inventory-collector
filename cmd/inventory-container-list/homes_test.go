package main

import (
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestHomeProvenance(t *testing.T) {
	passwd := "service:x:999:1::/var/www:/bin/false\n" +
		"person:x:1000:1::/data/BAIT/:/bin/false\n" +
		"other:x:65535:1::/custom/../custom/account:/bin/false\n" +
		"excluded:x:65534:1::/excluded:/bin/false\n" +
		"empty:x:1001:1:::/bin/false\nrelative:x:1002:1::relative:/bin/false\nrootdir:x:1003:1::/:/bin/false"
	homes := readHomes(strings.NewReader(passwd))
	for _, tt := range []struct {
		dir  string
		want bool
	}{
		{"/data/BAIT", false}, {"/data/BAIT/demo", false}, {"/data/BAIT2", true},
		{"/custom/account/site", false}, {"/var/www/site", true}, {"/excluded/site", true},
		{"/srv/web", false}, {"/opt/site", true},
	} {
		l := fmt.Sprintf(`%s,"com.docker.compose.project.working_dir":%q`, pair, tt.dir)
		d, _ := fake(t, twice(list(row("1", l)), img("")))
		d.homes = homes
		s, output := execute(t, d, true)
		if s.Instances[0].NameVerified != tt.want || strings.Contains(output, "BAIT") {
			t.Error("incorrect provenance or disclosure")
		}
	}
}

func TestHomeLimits(t *testing.T) {
	line := "#" + strings.Repeat("x", passwdLine-2) + "\n"
	exact := strings.Repeat(line, passwdBytes/passwdLine)
	for _, valid := range []string{exact, strings.Repeat("\n", passwdLines)} {
		if readHomes(strings.NewReader(valid)) == nil {
			t.Error("exact boundary rejected")
		}
	}
	for _, r := range []io.Reader{
		strings.NewReader(exact + "\n"),
		strings.NewReader("#" + line),
		strings.NewReader(strings.Repeat("\n", passwdLines+1)),
		strings.NewReader("broken\n"),
		strings.NewReader("x:x:bad:1::/data:/bin/false\n"),
		io.MultiReader(strings.NewReader(line), iotest.ErrReader(io.ErrUnexpectedEOF)),
	} {
		d, _ := fake(t, twice(list(row("1", pair+`,"com.docker.compose.project.working_dir":"/opt/site"`)), img("")))
		d.homes = readHomes(r)
		s, _ := execute(t, d, true)
		if d.homes != nil || s.Instances[0].NameVerified || s.Instances[0].Slot.Kind != "compose" {
			t.Error("unsafe fallback or lost slot")
		}
	}
}
