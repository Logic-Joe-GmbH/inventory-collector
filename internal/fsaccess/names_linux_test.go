package fsaccess

import (
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

func TestCMSConfigurationFiles(t *testing.T) {
	f := setup(t)
	r := f.host(t)
	for _, file := range []string{"plugins/demo/config.php", "typo3conf/AdditionalConfiguration.php", "config/system/additional.php", "sites/default/settings.local.php"} {
		p := f.dir + "/" + file
		put(t, p, "bait")
		put(t, path.Dir(p)+"/plugin.php", "header")
		if !DeniedName(p, true) || !DeniedName(strings.ToUpper(p), true) {
			t.Fatal("configuration admitted")
		}
		_, err := r.Open(p)
		want(t, err, ErrDenied)
		dir, err := (OS{}).OpenDirNoFollow(f.dir, path.Dir(file))
		must(t, err)
		d := &cmsDir{Dir: dir, owner: &Discovery{}}
		names, more, err := d.Names(1)
		must(t, err)
		if !slices.Equal(names, []string{"plugin.php"}) || more != 0 {
			t.Fatal("configuration offered or counted")
		}
		_, _, err = d.OpenAt(path.Base(file))
		want(t, err, ErrDenied)
		must(t, dir.Close())
		raw, err := os.Open(path.Dir(p))
		must(t, err)
		names, dropped, err := r.names(raw, path.Dir(p), 1)
		must(t, err)
		must(t, raw.Close())
		if !slices.Equal(names, []string{"plugin.php"}) || dropped.Count != 0 {
			t.Fatal("configuration consumed a reader slot")
		}
	}
	if DeniedName("/plugins/demo/additional.php", true) || DeniedName("/plugins/demo/settings.local.php", true) {
		t.Fatal("unrelated header denied")
	}
}

func TestDirectoryAndFileBaits(t *testing.T) {
	f := setup(t)
	r := f.host(t)
	for _, name := range strings.Fields(".ssh .gnupg .aws .azure .kube .docker .password-store secrets .secrets credentials .credentials gcloud keyrings .m2 .gradle") {
		p := f.dir + "/" + strings.ToUpper(name)
		put(t, p+"/entry", "bait")
		_, err := r.Open(p + "/entry")
		want(t, err, ErrDenied)
		_, err = r.ReadDir(p)
		want(t, err, ErrDenied)
		put(t, f.dir+"/files/"+name, "bait")
		_, err = r.Open(f.dir + "/files/" + name)
		want(t, err, ErrDenied)
	}
	for _, pattern := range append(append([]string{}, deniedAlways...), deniedForDetection...) {
		name := strings.ReplaceAll(pattern, "*", "probe")
		p := f.dir + "/dirs/" + name
		put(t, p+"/entry", "allowed")
		read(t, r, p+"/entry", "allowed")
		if _, err := r.ReadDir(p); err != nil {
			t.Fatal(pattern, err)
		}
		put(t, f.dir+"/bait/"+name, "bait")
		if _, err := r.Open(f.dir + "/bait/" + name); err != ErrDenied {
			t.Fatal(pattern, err)
		}
	}
	p := f.dir + "/secretstorage-3.3.3.dist-info/METADATA"
	put(t, p, "allowed")
	must(t, os.Symlink("secretstorage-3.3.3.dist-info/METADATA", f.dir+"/link"))
	_, err := WithFile(r, f.dir+"/link", func(file File) (int, error) {
		if file.Resolved() != p {
			t.Fatal("lost verified logical path")
		}
		return 0, nil
	})
	must(t, err)
	for _, event := range f.events {
		if strings.HasPrefix(event, "open ") && (strings.Contains(event, "/bait/") || strings.Contains(event, "/files/")) {
			t.Fatal("opened bait")
		}
	}
}

func TestMaskedLinksStopBeforeDevice(t *testing.T) {
	f := setup(t)
	dir := f.dir
	f.policy.Allow = func(p string) bool {
		if p == "/dev/null" {
			t.Fatal("mask reached target policy")
		}
		return strings.HasPrefix(p, dir+"/")
	}
	r := f.host(t)
	up := strings.Repeat("../", strings.Count(dir, "/"))
	for name, link := range map[string]string{
		"direct": "/dev/null", "chain": "direct", "relative": up + "dev/null", "other": "/dev/zero",
	} {
		must(t, os.Symlink(link, dir+"/"+name))
	}
	for _, name := range []string{"direct", "chain", "relative"} {
		_, err := r.Open(dir + "/" + name)
		want(t, err, ErrMasked)
		_, err = r.Stat(dir + "/" + name)
		want(t, err, ErrMasked)
	}
	for _, event := range f.events {
		if strings.Contains(event, " /dev") {
			t.Fatal("device access during mask recognition")
		}
	}
	_, err := r.Open(dir + "/other")
	if err == nil || err == ErrMasked {
		t.Fatal("unexpected device permission")
	}
}
