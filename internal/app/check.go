package app

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/detect"
)

// checkConfig reports everything that would keep a run from working, without
// collecting and without any network access.
func (s *session) checkConfig(configPath string) error {
	if err := s.load(configPath); err != nil {
		var problems config.Problems
		if errors.As(err, &problems) {
			for _, problem := range problems {
				fmt.Fprintf(s.env.Stdout, "problem: %s\n", problem)
			}
			return fmt.Errorf("%d problems in the configuration", len(problems))
		}
		return err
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
	report(nil, "configuration %s belongs to the administrator and is valid", configPath)
	report(nil, "target %s, host label %q", cfg.PlatformURL, cfg.HostLabel)
	_, err := config.ReadToken(s.guard, cfg.TokenFile)
	report(err, "token_file holds a token and is not accessible to others")
	if cfg.CAFile != "" {
		_, err := s.roots()
		report(err, "ca_file holds a certificate")
	}
	for name, path := range map[string]string{"state_file": cfg.StateFile, "log_file": cfg.LogFile} {
		info, err := s.guard.Stat(filepath.Dir(path))
		if err == nil && !info.IsDir {
			err = errors.New("is not a directory")
		}
		if err != nil {
			err = fmt.Errorf("%s: directory %s: %w", name, filepath.Dir(path), err)
		}
		report(err, "directory of %s exists", name)
	}
	for _, app := range cfg.Applications {
		kinds := make([]string, 0, len(app.Kind))
		for kind := range app.Lockfiles() {
			kinds = append(kinds, kind)
		}
		sort.Strings(kinds)
		for _, kind := range kinds {
			path := app.Lockfiles()[kind]
			_, err := s.guard.Stat(path)
			if err != nil {
				err = fmt.Errorf("application %s: %s cannot be read", app.Service, path)
			}
			if app.Discovered {
				report(err, "found application %s (key %s, assigned in the platform): %s", app.Label, app.Key, path)
				continue
			}
			report(err, "application %s (%s, system %s): %s", app.Service, app.Environment, app.System, path)
		}
	}
	for _, rule := range cfg.ProductRules {
		_, err := s.guard.Stat(rule.File)
		if err != nil {
			err = fmt.Errorf("product rule %s: %s cannot be read", rule.Name, rule.File)
		}
		report(err, "product rule %s: %s", rule.Name, rule.File)
	}
	if cfg.ContainerList != "" {
		_, err := s.guard.Stat(cfg.ContainerList)
		if err != nil {
			err = fmt.Errorf("container_list: %s cannot be read", cfg.ContainerList)
		}
		report(err, "container list %s", cfg.ContainerList)
	}
	if cfg.Syft != nil {
		var err error
		if program, ok := detect.OpenSyft(s.guard, cfg.Syft, s.env.AdminUID); ok {
			program.Close()
		} else {
			err = errors.New("syft: the program or a directory above it can be changed by others, or it does not have the stated checksum; it will not run")
		}
		report(err, "syft %s has the stated checksum", cfg.Syft.Path)
	}
	if problems > 0 {
		return fmt.Errorf("%d problems", problems)
	}
	return nil
}
