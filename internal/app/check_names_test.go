package app

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

type checkStatFS struct {
	*recordingFS
	stats []string
}

func (f *checkStatFS) Stat(path string) (fsaccess.Info, error) {
	f.stats = append(f.stats, path)
	return f.recordingFS.Stat(path)
}

func TestCheckNamesAndErrors(t *testing.T) {
	h := testhost.Build(t, "https://ingest.example.test")
	for _, hide := range []bool{false, true} {
		run := newInvocation(h, nil, "check-config")
		files := &checkStatFS{recordingFS: run.files}
		s := session{env: run.env, guard: fsaccess.NewGuard(files)}
		if err := s.load(h.ConfigPath); err != nil {
			t.Fatal(err)
		}
		// Switch after load so even a direct Stat that the guard would
		// normally reject under no_names reaches the recording filesystem.
		files.stats = nil
		s.cfg.NoNames = hide
		s.cfg.DiscoveryNoLabels = true
		s.cfg.CMSContentDirs = []config.ContentDir{{Content: "/home/qzmark/data"}, {Content: "/srv/plain"}}
		configured := s.cfg.Applications
		s.cfg.Applications = append(s.cfg.Applications,
			config.Application{Discovered: true, Key: "1234567890abcdef", Service: "qzmarkservice", Label: "qzmarklabel",
				Path: "/home/qzmark/site", Kind: []string{"npm"}, CMSFile: "/home/qzmark/cms"},
			config.Application{Service: "qzmarkadmin", Path: "/home/qzmark/app", Kind: []string{"npm"}},
		)
		s.cfg.TokenFile = "/tmp/qzmark/token"
		s.cfg.CAFile = "/media/qzmark/ca"
		s.cfg.StateFile = "/home/qzmark/state"
		s.cfg.LogFile = "/run/media/qzmark/log"
		err := s.checkEntries("/home/qzmark/config")
		if err == nil {
			t.Fatal("broken files passed")
		}
		got := run.stdout.String() + run.stderr.String() + err.Error()
		if strings.Contains(got, "qzmark") || strings.Contains(got, "/home/") {
			t.Fatal("sensitive name or location in diagnostics")
		}
		for _, app := range configured {
			for _, path := range app.Lockfiles() {
				if slices.Contains(files.stats, path) == hide {
					t.Fatalf("unexpected direct lockfile check (no_names=%t)", hide)
				}
			}
		}
		if strings.Contains(got, "problem: applications[3] npm: cannot be read") == hide {
			t.Fatal("unexpected configured application diagnostic")
		}
		for _, required := range []string{"key 1234567890abcdef): npm", "key 1234567890abcdef): CMS extensions", "token_file", "ca_file", "state_file", "log_file"} {
			if !strings.Contains(got, required) {
				t.Errorf("missing %s: %s", required, got)
			}
		}
		for _, admin := range []string{"application website (production, system sys_website_prod)", "/srv/plain", "https://ingest.example.test"} {
			if strings.Contains(got, admin) == hide {
				t.Errorf("admin visibility for %s: %s", admin, got)
			}
		}
	}
	if strings.Contains(checkError("configuration", errors.New("/home/qzmark/config: denied")).Error(), "qzmark") {
		t.Fatal("configuration path leaked")
	}
}

func TestCheckProtectedUpgrade(t *testing.T) {
	// Step 10 uses the installed command with the existing 0.4.2 entries
	// and no collect list. The first discovery has not run yet.
	h := testhost.Build(t, "https://ingest.example.test")
	if h.Config["collect"] != nil || len(h.Config["applications"].([]map[string]any)) != 2 {
		t.Fatal("expected the legacy profile with two configured applications")
	}
	h.Config["no_names"] = true
	h.Config["discovery_dir"] = t.TempDir()
	h.WriteConfig(t)
	run := sshInvocation(h, "check-config")
	if Run(run.env) != exitOK || strings.Contains(run.stdout.String(), "problem:") {
		t.Fatal("protected upgrade failed before first discovery")
	}
	if run.stderr.String() != "found applications are left out: cannot validate discovery\n" {
		t.Fatal("missing or unexpected discovery diagnostic")
	}
	for _, notice := range []string{protectedAppsNoticeEN, protectedAppsNoticeDE} {
		if strings.Count(run.stdout.String(), "notice: "+notice+"\n") != 1 {
			t.Fatal("expected one notice per language")
		}
	}
	output := run.stdout.String() + run.stderr.String()
	assertNoMarker(t, h, "protected check-config", []byte(output))
	for _, local := range []string{"/", "website", "shop-frontend", "sys_shop_staging", "web-01", "ingest.example.test", "applications[", "composer.lock", "package-lock.json", "pnpm-lock.yaml"} {
		if strings.Contains(output, local) {
			t.Fatal("local identity or path in protected check-config")
		}
	}
	if !slices.Equal(run.files.open, []string{h.ConfigPath, h.TokenFile}) || len(run.files.list) != 0 {
		t.Fatal("unexpected file or directory opened by check-config")
	}
}

func TestCheckEntryFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		want string
	}{
		{"open", "problem: application website (production, system sys_website_prod): "},
		{"token", "problem: token_file: does not exist"},
		{"configuration", "problem: platform_url: must be an https address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testhost.Build(t, "https://ingest.example.test")
			h.Config["no_names"] = tc.name != "open"
			switch tc.name {
			case "open":
				h.Config["applications"].([]map[string]any)[0]["path"] = h.Root + "/srv/missing"
			case "token":
				h.Config["token_file"] = h.Root + "/qzmark"
			case "configuration":
				h.Config["platform_url"] = "http://qzmark.example.test"
			}
			h.WriteConfig(t)
			run := newInvocation(h, nil, "check-config")
			run.env.Version = "0.6.0"
			if Run(run.env) != exitFailed || !strings.Contains(run.stdout.String(), tc.want) {
				t.Fatal("missing check-config error")
			}
			if strings.Contains(run.stdout.String()+run.stderr.String(), "qzmark") {
				t.Fatal("local value in diagnostic")
			}
		})
	}
}

func TestCheckSelectionNotice(t *testing.T) {
	h := testhost.Build(t, "https://ingest.example.test")
	h.Config["collect"] = []string{"applications", "cms"}
	h.Config["discovery_off"], h.Config["discovery_cms_off"] = true, true
	h.WriteConfig(t)
	run := newInvocation(h, nil, "check-config")
	if Run(run.env) != exitOK || !strings.Contains(run.stdout.String(), "notice: discovery_off") ||
		!strings.Contains(run.stdout.String(), "notice: discovery_cms_off") {
		t.Fatal(run.stdout.String(), run.stderr.String())
	}
}

func TestCheckCMSComposerNotice(t *testing.T) {
	both := []string{"applications", "cms"}
	cms := []string{"cms"}
	for _, tc := range []struct {
		name         string
		collect      []string
		discoveryOff bool
		cmsOff       bool
		configured   bool
		want         bool
	}{
		{"default", nil, false, false, false, false},
		{"both", both, false, false, false, false},
		{"both with configured", both, false, false, true, false},
		{"applications only", []string{"applications"}, false, false, true, false},
		{"empty", []string{}, false, false, true, false},
		{"CMS only", cms, false, false, false, true},
		{"CMS veto", cms, false, true, true, false},
		{"automatic search off", both, true, false, false, true},
		{"configured only", both, true, false, true, true},
		{"configured by default", nil, true, false, true, true},
		{"configured CMS veto", both, true, true, true, false},
		{"configured but excluded", cms, true, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testhost.Build(t, "https://ingest.example.test")
			if tc.collect != nil {
				h.Config["collect"] = tc.collect
			}
			if !tc.configured {
				delete(h.Config, "applications")
			}
			h.Config["discovery_off"] = tc.discoveryOff
			h.Config["discovery_cms_off"] = tc.cmsOff
			for _, hidden := range []bool{false, true} {
				h.Config["no_names"] = hidden
				h.WriteConfig(t)
				run := newInvocation(h, nil, "check-config")
				run.env.Version = "0.6.0"
				code := Run(run.env)
				out := run.stdout.String()
				if code != exitOK || strings.Contains(out, "problem:") {
					t.Fatalf("unexpected check-config status %d (no_names=%t)", code, hidden)
				}
				wantProtected := hidden && tc.configured && (tc.collect == nil || slices.Contains(tc.collect, "applications"))
				for _, notice := range []string{
					"notice: With name protection enabled, discovery is responsible for checking the lockfiles of configured applications.",
					"notice: Bei aktivem Namensschutz ist die Suche für die Prüfung der Sperrdateien eingetragener Anwendungen zuständig.",
				} {
					if n := strings.Count(out, notice+"\n"); n > 1 || (n == 1) != wantProtected {
						t.Fatalf("wrong protected application notice (no_names=%t)", hidden)
					}
				}
				if strings.Contains(out, "notice: discovery_cms_off") != tc.cmsOff ||
					strings.Contains(out, "notice: discovery_off") != tc.discoveryOff {
					t.Fatal("unexpected configuration status or veto notice")
				}
				for _, notice := range []string{
					"notice: Automatic application discovery is off. Identifying Shopware 6, Magento 2 and Ibexa DXP requires composer.lock. This also applies to WordPress on Bedrock if only Composer identifies the core. Direct detection remains possible for WordPress via wp-includes/version.php (also under web/wp on Bedrock) and for Shopware 5 via engine/Shopware/Kernel.php.",
					"notice: Die automatische Anwendungssuche ist aus. Für die Erkennung von Shopware 6, Magento 2 und Ibexa DXP ist composer.lock nötig. Bei WordPress mit Bedrock gilt das nur, wenn der Kern ausschließlich über Composer erkennbar ist. WordPress lässt sich weiterhin direkt über wp-includes/version.php erkennen (bei Bedrock auch unter web/wp), Shopware 5 über engine/Shopware/Kernel.php.",
				} {
					if n := strings.Count(out, notice+"\n"); n > 1 || (n == 1) != tc.want {
						t.Fatalf("wrong Composer notice (no_names=%t)", hidden)
					}
				}
				if strings.Contains(out, "Shopware 5") != tc.want || strings.Contains(out, "Shopware 6") != tc.want {
					t.Fatal("unexpected CMS scope")
				}
				output := out + run.stderr.String()
				if hidden && (strings.Contains(output, h.Root) || strings.Contains(output, "website") || strings.Contains(output, "web-01") || strings.Contains(output, "applications[")) {
					t.Fatal("local identity in protected output")
				}
				if !slices.Equal(run.files.open, []string{h.ConfigPath, h.TokenFile}) {
					t.Fatal("unexpected file opened by check-config")
				}
			}
		})
	}
}
