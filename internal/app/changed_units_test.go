package app

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func changeDirectives(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile("../../deploy/systemd/inventory-collector" + name)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

// A closed list also rejects resets, duplicate directives, a starter,
// service settings, new dependencies and independent timer activation.
func TestPackageChangeUnits(t *testing.T) {
	for suffix, want := range map[string][]string{
		".path": {
			"[Unit]", "Description=Watch installed package databases for inventory changes",
			"[Path]",
			"PathChanged=/var/lib/dpkg/status",
			"PathChanged=/lib/apk/db/installed",
			"PathChanged=/var/lib/rpm/rpmdb.sqlite",
			"PathChanged=/var/lib/rpm/Packages",
			"PathChanged=/usr/lib/sysimage/rpm/rpmdb.sqlite",
			"PathChanged=/usr/lib/sysimage/rpm/Packages",
			"Unit=inventory-collector-changed.timer",
			"[Install]", "WantedBy=multi-user.target",
		},
		".timer": {
			"[Unit]", "Description=Schedule an inventory run after the first package change",
			"[Timer]",
			"OnActiveSec=30min",
			"RandomizedDelaySec=15min",
			"RemainAfterElapse=no",
			"Unit=inventory-collector.service",
		},
	} {
		t.Run(suffix[1:], func(t *testing.T) {
			if got := changeDirectives(t, "-changed"+suffix); !slices.Equal(got, want) {
				t.Fatalf("unexpected change trigger directives: %q", got)
			}
		})
	}
}

func TestPackageChangeFallback(t *testing.T) {
	daily := changeDirectives(t, ".timer")
	for _, line := range []string{"OnCalendar=daily", "Persistent=yes", "WantedBy=timers.target"} {
		if !slices.Contains(daily, line) {
			t.Errorf("daily fallback missing %s", line)
		}
	}
	for _, line := range daily {
		if strings.HasPrefix(line, "Unit=") && line != "Unit=inventory-collector.service" {
			t.Fatal("daily timer points to a different service")
		}
	}
}
