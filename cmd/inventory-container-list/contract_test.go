package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestIdentity(t *testing.T) {
	other := strings.Replace(pair, "web", "worker", 1)
	db := `"coolify.databaseUuid":"Db-1"`
	pr := `"coolify.pullRequestId":"0"`
	stack := `"coolify.serviceUuid":"Svc"`
	app := `"coolify.applicationUuid":"App"`
	gap := identity{Kind: "identity_unknown", Reason: "unproven"}
	hash, n, _ := strings.Cut(runtimePair, ",")
	for _, tt := range []struct {
		name, c, image string
		want           identity
	}{
		{"none", "", "", gap},
		{"sentinel", `"coolify.managed":"true"`, "", gap},
		{"inherited", pair, pair, gap},
		{"incomplete", `"com.docker.compose.service":"web"`, "", gap},
		{"spoof", pair + "," + runtimePair, pair + "," + runtimePair, gap},
		{"hash", other + "," + runtimePair, pair + "," + hash, gap},
		{"number", other + "," + runtimePair, pair + "," + n, gap},
		{"changed", other, pair, gap},
		{"only_hash", other + "," + hash, pair, gap},
		{"only_number", other + "," + n, pair, gap},
		{"worker", other + "," + runtimePair, `"com.docker.compose.project":"x"`, identity{Kind: "compose", Project: "cb", Role: "worker"}},
		{"plain", pair + `,"com.docker.compose.oneoff":"False"`, "", identity{Kind: "compose", Project: "cb", Role: "web"}},
		{"once", pair + `,"com.docker.compose.oneoff":"True"`, "", identity{Kind: "identity_unknown", Reason: "compose_oneoff"}},
		{"database", db, "", identity{Kind: "database", Role: "database", UUID: "Db-1", Preview: "0"}},
		{"preview", db + `,"coolify.pullRequestId":"2"`, "", identity{Kind: "database", Role: "database", UUID: "Db-1", Preview: "2"}},
		{"service", stack + "," + pair + "," + pr, "", identity{Kind: "service", Role: "web", UUID: "Svc", Preview: "0"}},
		{"application", app + "," + pair + "," + pr, "", identity{Kind: "application", Role: "web", UUID: "App", Preview: "0"}},
		{"legacy", `"coolify.applicationId":"2",` + pair + "," + pr, "", gap},
		{"missing_pr", stack + "," + pair, "", gap},
		{"missing_role", app + "," + pr, "", gap},
		{"conflict", app + "," + db + "," + pr + "," + pair, "", gap},
		{"inherited_preview", db + "," + pr, `"coolify.pullRequestId":"1"`, gap},
		{"suspect_missing", db, pr, gap},
		{"inherited_uuid", db, `"coolify.databaseUuid":"other"`, gap},
		{"no_fallback", stack + "," + pair + "," + pr, stack, gap},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := check(t, twice(list(row("1", tt.c)), img(tt.image)), true, listGET, imageGET, listGET)
			if s.Instances[0].Slot != tt.want {
				t.Fatalf("got %+v", s.Instances[0].Slot)
			}
		})
	}
	check(t, []response{reply(list(row("1", db))), reply(img("")), reply(list(row("1", db+","+pr)))}, true, listGET, imageGET, listGET)
}

func TestFields(t *testing.T) {
	for _, tt := range []struct{ key, good, bad string }{
		{compose + "project", strings.Repeat("a", 63), "A"},
		{compose + "service", strings.Repeat("_", 63), "a/b"},
		{compose + "config-hash", strings.Repeat("0", 64), strings.Repeat("F", 64)},
		{compose + "container-number", "9999999999", "01"},
		{compose + "oneoff", "False", "true"},
		{"coolify.applicationUuid", strings.Repeat("A", 64), "-a"},
		{"coolify.serviceUuid", strings.Repeat("a", 64), "a_"},
		{"coolify.databaseUuid", strings.Repeat("1", 64), "ä"},
		{"coolify.applicationId", strings.Repeat("1", 19), "0"},
		{"coolify.pullRequestId", strings.Repeat("9", 19), "00"},
	} {
		t.Run(tt.key, func(t *testing.T) {
			label := func(v string) string { return fmt.Sprintf("%q:%q", tt.key, v) }
			check(t, twice(list(row("1", label(tt.good))), img(label(tt.good))), true, listGET, imageGET, listGET)
			for _, bad := range []string{label(""), label(tt.bad), label(tt.good + "1"), label(tt.good) + "," + label(tt.good), fmt.Sprintf("%q:0", tt.key), fmt.Sprintf("%q:%q", strings.ToUpper(tt.key), tt.good)} {
				check(t, []response{reply(list(row("1", bad)))}, false, listGET)
				check(t, []response{reply(list(row("1", ""))), reply(img(bad))}, false, listGET, imageGET)
			}
		})
	}
	base := list(row("1", ""))
	for _, v := range []string{"repo", "r.example:5000/path/x:Tag@" + sha, sha, strings.Repeat("a", 255)} {
		check(t, twice(strings.Replace(base, "demo:1", v, 1), img("")), true, listGET, imageGET, listGET)
	}
	for _, v := range []string{"", "UPPER", "repo:bad:tag", "user:pwd@host/repo", "http://host/repo", "repo@" + sha[:70], "repo@sha512:12", strings.Repeat("a", 256), "repo/../x", "repo?x", "repo#x", "repo:ä"} {
		check(t, []response{reply(strings.Replace(base, "demo:1", v, 1))}, false, listGET)
	}
	for _, bad := range []string{strings.Replace(base, "Id", "ID", 1), strings.Replace(base, "ImageID", "imageID", 1), strings.Replace(base, "Labels", "labels", 1), strings.Replace(base, "111", "11", 1), strings.Replace(base, sha, sha[:70], 1), strings.Replace(base, sha, sha+"/../x", 1), strings.Replace(base, sha, strings.ToUpper(sha), 1), strings.Replace(base, "{}", "null", 1), strings.Replace(base, `"Image"`, `"Imag\u0065":"x","Image"`, 1), list(row("1", ""), row("1", "")), base + "[]", "[{}]", "null", "[", base[:len(base)-1]} {
		check(t, []response{reply(bad)}, false, listGET)
	}
	check(t, twice(base, `{"Config":{}}`), true, listGET, imageGET, listGET)
	for _, bad := range []string{"{}", `{"Config":null}`, `{"Config":{"labels":{}}}`, `{"Config":{"Labels":[]}}`, `{"Config":{"Labels":{},"Labels":{}}}`, `{"Config":{"Labels":{},"Env":[`} {
		check(t, []response{reply(base), reply(bad)}, false, listGET, imageGET)
	}
}

func TestDocker28NullImageLabels(t *testing.T) {
	image, err := os.ReadFile("testdata/image-28.0.4.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, response := range []string{string(image), `{"Config":{"Labels":null}}`} {
		d, _ := fake(t, twice(list(row("1", pair), row("2", "")), response))
		s, out := execute(t, d, true)
		if s.Count != 2 || s.Instances[0].Slot.Kind != "compose" || s.Instances[1].Slot.Kind != "identity_unknown" || strings.Contains(out, "BAIT") {
			t.Fatal("invalid image comparison")
		}
	}
	check(t, []response{reply(list(row("1", `"coolify.databaseUuid":null`)))}, false, listGET)
}

func TestBait(t *testing.T) {
	b := strings.Replace(list(row("1", pair+`,"private":"BAIT_LABEL"`)), `"Id"`, `"Command":"BAIT_CMD","Mounts":[{"Source":"BAIT_MOUNT"}],"NetworkSettings":{"IP":"BAIT_IP","n":[null,true,false,1e2]},"Id"`, 1)
	im := `{"Config":{"Env":["BAIT_ENV"],"Labels":{"private":"BAIT_IMAGE"}}}`
	for _, ok := range []bool{true, false} {
		replies := twice(b, im)
		if !ok {
			replies[2] = reply(b + "BAIT_TAIL")
		}
		d, _ := fake(t, replies)
		_, all := execute(t, d, ok)
		if strings.Contains(all, "BAIT") {
			t.Fatal("sensitive content")
		}
	}
	check(t, []response{reply(strings.Replace(b, `"IP":`, `"IP":1,"IP":`, 1))}, false, listGET)
}

func TestBudgets(t *testing.T) {
	for _, n := range []int{30, 31} {
		body := strings.Replace(list(row("1", "")), `"Id":`, `"x":`+strings.Repeat("[", n)+"0"+strings.Repeat("]", n)+`,"Id":`, 1)
		if n == 30 {
			check(t, twice(body, img("")), true, listGET, imageGET, listGET)
		} else {
			check(t, []response{reply(body)}, false, listGET)
		}
	}
	pad := func(v string, n int) string { return v + strings.Repeat(" ", n-len(v)) }
	for _, extra := range []int{0, 1} {
		r := response{body: pad("[]", listLimit+extra), compress: true}
		if extra == 0 {
			check(t, []response{r, reply("[]")}, true, listGET, listGET)
		} else {
			check(t, []response{r}, false, listGET)
		}
		body := list(row("1", ""))
		replies := twice(body, pad(img(""), imageLimit+extra))
		if extra == 0 {
			check(t, replies, true, listGET, imageGET, listGET)
		} else {
			check(t, replies, false, listGET, imageGET)
		}
	}
	if totalLimit != 64<<20 || listLimit != 16<<20 || imageLimit != 2<<20 || fileLimit != 2<<20 {
		t.Fatal("budget drift")
	}
	// Two full lists, sixteen full images and one more image take
	// exactly 64 MiB if the very first image leaves room for the last.
	var rows []string
	paths := []string{listGET}
	for i := range 17 {
		id := fmt.Sprintf("sha256:%064x", i)
		r := strings.Replace(row("1", ""), strings.Repeat("1", 64), fmt.Sprintf("%064x", i), 1)
		rows = append(rows, strings.Replace(r, sha, id, 1))
		paths = append(paths, "GET /images/"+id+"/json")
	}
	full := reply(pad(list(rows...), listLimit))
	image := reply(pad(img(""), imageLimit))
	for _, extra := range []int{0, 1} {
		replies := []response{full, reply(pad(img(""), imageLimit-len(img(""))+extra))}
		for range 15 {
			replies = append(replies, image)
		}
		check(t, append(replies, reply(img("")), full), extra == 0, append(paths, listGET)...)
	}
	d, _ := fake(t, nil)
	ctx, cancel := context.WithCancel(d.ctx)
	d.ctx = ctx
	cancel()
	if s, _ := execute(t, d, false); s.Error != "timeout" {
		t.Fatal("deadline")
	}
	var many []string
	for i := range 10000 {
		many = append(many, strings.Replace(row("1", ""), strings.Repeat("1", 64), fmt.Sprintf("%064x", i), 1))
	}
	s := check(t, twice(list(many...), img("")), false, listGET, imageGET, listGET)
	if s.Error != "output_failed" {
		t.Fatal("oversize output")
	}
}
