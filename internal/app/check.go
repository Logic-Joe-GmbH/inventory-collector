package app

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
)

// The CLI has no locale selector. Keep both versions of these notices
// independent of local names, paths and discovery results.
const (
	cmsComposerNoticeEN = "Automatic application discovery is off. Identifying Shopware 6, Magento 2 and Ibexa DXP requires composer.lock. This also applies to WordPress on Bedrock if only Composer identifies the core. Direct detection remains possible for WordPress via wp-includes/version.php (also under web/wp on Bedrock) and for Shopware 5 via engine/Shopware/Kernel.php."
	cmsComposerNoticeDE = "Die automatische Anwendungssuche ist aus. Für die Erkennung von Shopware 6, Magento 2 und Ibexa DXP ist composer.lock nötig. Bei WordPress mit Bedrock gilt das nur, wenn der Kern ausschließlich über Composer erkennbar ist. WordPress lässt sich weiterhin direkt über wp-includes/version.php erkennen (bei Bedrock auch unter web/wp), Shopware 5 über engine/Shopware/Kernel.php."

	protectedAppsNoticeEN = "With name protection enabled, discovery is responsible for checking the lockfiles of configured applications."
	protectedAppsNoticeDE = "Bei aktivem Namensschutz ist die Suche für die Prüfung der Sperrdateien eingetragener Anwendungen zuständig."
)

// checkConfig reports everything that would keep a run from working, without
// collecting and without any network access.
func (s *session) checkConfig(configPath string) error {
	// load normally prints a discovery error including its path. Report the
	// state below without disclosing names from a failed generation.
	stderr := s.env.Stderr
	s.env.Stderr = io.Discard
	err := s.load(configPath)
	s.env.Stderr = stderr
	if err != nil {
		var problems config.Problems
		if errors.As(err, &problems) {
			for _, problem := range problems {
				fmt.Fprintf(s.env.Stdout, "problem: %s\n", problem)
			}
			return fmt.Errorf("%d problems in the configuration", len(problems))
		}
		return checkError("configuration", err)
	}
	if s.foundErr != nil {
		fmt.Fprintln(stderr, "found applications are left out: cannot validate discovery")
	}
	return s.checkEntries(configPath)
}

func (s *session) checkEntries(configPath string) error {
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return errors.New("configuration: cannot check names")
	}
	policy, err := s.cfg.Names(salt[:], nil)
	if err != nil {
		return err
	}
	// Probe a fixed label, never a derived key. Admin-supplied paths are
	// sources, including both halves of a configured content directory.
	visible := func(paths ...string) bool {
		for i, p := range paths {
			if root := s.env.SystemRoot; root != "" && strings.HasPrefix(p, root+"/") {
				paths[i] = strings.TrimPrefix(p, root)
			}
		}
		name, err := policy.Local(identity.Service, identity.Host, "configured", identity.SystemDirectory, paths...)
		return err == nil && name.Label != ""
	}
	cfg := s.cfg
	problems := 0
	report := func(err error, format string, args ...any) {
		if err != nil {
			problems++
			fmt.Fprintf(s.env.Stdout, "problem: %v\n", err)
			return
		}
		fmt.Fprintf(s.env.Stdout, "ok: "+format+"\n", args...)
	}
	if visible(configPath) {
		report(nil, "configuration %s belongs to the administrator and is valid", configPath)
	} else {
		report(nil, "configuration belongs to the administrator and is valid")
	}
	if visible() {
		report(nil, "target %s, host label %q", cfg.PlatformURL, cfg.HostLabel)
	} else {
		report(nil, "platform_url and host_label are valid")
	}
	_, err = config.ReadToken(s.guard, cfg.TokenFile)
	report(checkError("token_file", err), "token_file holds a token and is not accessible to others")
	if cfg.CAFile != "" {
		_, err := s.roots()
		report(checkError("ca_file", err), "ca_file holds a certificate")
	}
	for _, file := range []struct{ name, path string }{{"state_file", cfg.StateFile}, {"log_file", cfg.LogFile}} {
		info, err := s.guard.Stat(filepath.Dir(file.path))
		if err == nil && !info.IsDir {
			err = errors.New("is not a directory")
		}
		report(checkError(file.name, err), "directory of %s exists", file.name)
	}
	protectedApps := false
	for i, app := range cfg.Applications {
		if !cfg.CheckApplication(app) {
			continue
		}
		// Only discovery has the stable salt for these entries. AllowPaths
		// deliberately leaves their lockfiles outside the direct check.
		if cfg.NoNames && !app.Discovered {
			protectedApps = true
			continue
		}
		var kinds []string
		for kind := range app.Lockfiles() {
			kinds = append(kinds, kind)
		}
		sort.Strings(kinds)
		for _, kind := range kinds {
			path := app.Lockfiles()[kind]
			_, err := s.guard.Stat(path)
			label := fmt.Sprintf("applications[%d] %s", i, kind)
			switch {
			case app.Discovered:
				label = foundFile(app, kind)
			case visible(path):
				label = fmt.Sprintf("application %s (%s, system %s): %s", app.Service, app.Environment, app.System, path)
			}
			report(checkError(label, err), "%s", label)
		}
	}
	if protectedApps {
		fmt.Fprintln(s.env.Stdout, "notice:", protectedAppsNoticeEN)
		fmt.Fprintln(s.env.Stdout, "notice:", protectedAppsNoticeDE)
	}
	for _, app := range cfg.Applications {
		if app.CMSFile != "" && cfg.Enabled("cms") {
			_, err := s.guard.Stat(app.CMSFile)
			label := foundFile(app, "CMS extensions")
			report(checkError(label, err), "%s, read by the discovery", label)
		}
	}
	unused, known := s.found.Unused(cfg.CMSContentDirs)
	for index, entry := range cfg.CMSContentDirs {
		label := fmt.Sprintf("cms_content_dirs[%d]", index)
		if visible(entry.Content) && (entry.Root == "" || visible(entry.Root)) {
			label += " " + contentDirText(entry)
		}
		switch status, without := unused[index]; {
		case !cfg.Enabled("cms"):
			fmt.Fprintf(s.env.Stdout, "notice: %s: CMS collection disabled\n", label)
		case !known:
			fmt.Fprintf(s.env.Stdout, "notice: %s: the discovery reads it on its next run\n", label)
		case without:
			fmt.Fprintf(s.env.Stdout, "notice: %s has no effect: %s\n", label, contentDirWhy(status))
		default:
			report(nil, "%s: used by the discovery", label)
		}
	}
	if cfg.DiscoveryOff {
		fmt.Fprintln(s.env.Stdout, "notice: discovery_off disables application discovery even if selected")
	}
	if cfg.DiscoveryCMSOff {
		fmt.Fprintln(s.env.Stdout, "notice: discovery_cms_off: no CMS is read; extensions of a core the lockfile names are reported as not collected")
	}
	// Explicit entries do not restore automatic application discovery.
	if cfg.Enabled("cms") && !cfg.Enabled("applications") {
		fmt.Fprintln(s.env.Stdout, "notice:", cmsComposerNoticeEN)
		fmt.Fprintln(s.env.Stdout, "notice:", cmsComposerNoticeDE)
	}
	for i, rule := range s.directConfig().ProductRules {
		_, err := s.guard.Stat(rule.File)
		label := fmt.Sprintf("product_rules[%d]", i)
		if visible(rule.File) {
			label = fmt.Sprintf("product rule %s: %s", rule.Name, rule.File)
		}
		report(checkError(label, err), "%s", label)
	}
	if cfg.ContainerList != "" && cfg.Enabled("containers") {
		_, err := s.guard.Stat(cfg.ContainerList)
		label := "container_list"
		if visible(cfg.ContainerList) {
			label = "container list " + cfg.ContainerList
		}
		report(checkError(label, err), "%s", label)
	}
	if cfg.Syft != nil {
		// Not a problem: the run reports the directories as unsupported instead of failing.
		fmt.Fprintf(s.env.Stdout, "notice: %s\n", syftNotice(cfg))
	}
	if problems > 0 {
		return fmt.Errorf("%d problems", problems)
	}
	return nil
}

// Generation 4 can add a verified LocalName here. Legacy labels are untrusted.
func foundFile(app config.Application, kind string) string {
	return fmt.Sprintf("found application (key %s): %s", identity.LocalKey(app.Key), kind)
}

func checkError(field string, err error) error {
	if err == nil {
		return nil
	}
	reason := "cannot be read"
	switch {
	case errors.Is(err, fs.ErrNotExist):
		reason = "does not exist"
	case errors.Is(err, fs.ErrPermission):
		reason = "permission denied"
	default:
		for _, fixed := range []string{
			"must not be accessible to others", "must belong to the administrator",
			"must not be writable by group or others", "must be a regular file",
			"does not contain a token", "contains no certificate", "is not a directory",
			"unknown field", "duplicate or null switch", "unknown or duplicate family",
			"check JSON syntax and field types", "content after the JSON document",
		} {
			if strings.Contains(err.Error(), fixed) {
				reason = fixed
				break
			}
		}
	}
	return fmt.Errorf("%s: %s", field, reason)
}
