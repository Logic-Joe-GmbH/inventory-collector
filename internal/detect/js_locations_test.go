package detect

import (
	"strings"
	"testing"
)

const pnpmGraph = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      x:
        version: 1.0.0
packages:
  x@1.0.0: {}
  y@1.0.0: {}
  child@3.0.0: {}
snapshots:
  x@1.0.0:
    dependencies:
      y: 1.0.0
  y@1.0.0:
    dependencies:
      child: 3.0.0
  child@3.0.0: {}
`

func TestJSPnpmGraph(t *testing.T) {
	short := strings.Replace(pnpmGraph, "      y: 1.0.0", "      y: 1.0.0\n      child: 3.0.0", 1)
	direct := strings.Replace(short, "packages:", "      child:\n        version: 3.0.0\npackages:", 1)
	for i, data := range []string{pnpmGraph, short, direct, strings.ReplaceAll(direct, "3.0.0", "4.0.0"), pnpmGraph} {
		got := pnpmLock([]byte(data), true)
		if got.Status != lockRead || len(got.Dependencies) != 3 || got.Skipped != 0 {
			t.Fatal("incomplete graph", i)
		}
		child := got.Dependencies[2]
		if child.Name != "child" || child.InstanceKey != "" || child.Direct != (i == 2 || i == 3) {
			t.Fatal("graph path became a location", i)
		}
	}
}

func TestJSPnpmAmbiguity(t *testing.T) {
	for _, peers := range []bool{false, true} {
		first, second := "3.0.0", "4.0.0"
		packages := "  child@3.0.0: {}\n  child@4.0.0: {}"
		if peers {
			first, second = "3.0.0(peer@1.0.0)", "3.0.0(peer@2.0.0)"
			packages = "  child@3.0.0: {}"
		}
		data := strings.Replace(pnpmGraph, "  child@3.0.0: {}\nsnapshots:", packages+"\nsnapshots:", 1)
		data = strings.Replace(data, "      y: 1.0.0", "      y: 1.0.0\n      child: "+second, 1)
		data = strings.Replace(data, "      child: 3.0.0\n  child@3.0.0: {}", "      child: "+first+"\n  child@"+first+": {}\n  child@"+second+": {}", 1)
		got := pnpmLock([]byte(data), true)
		if got.Status != StatusPartial || got.Skipped != 2 || len(got.Dependencies) != 2 {
			t.Fatal("ambiguous transitive installations", peers)
		}
		// The root has an explicit link, the other variant lacks a place.
		one := strings.Replace(data, "packages:", "      child:\n        version: "+first+"\npackages:", 1)
		got = pnpmLock([]byte(one), true)
		if got.Status != StatusPartial || got.Skipped != 1 || len(got.Dependencies) != 3 || !got.Dependencies[2].Direct {
			t.Fatal("unambiguous direct dependency discarded", peers)
		}

		projects := "  apps/store/front:\n    dependencies:\n      child:\n        version: " + first +
			"\n  apps/store/back:\n    dependencies:\n      child:\n        version: " + second + "\n"
		for _, change := range []bool{false, true} {
			both := strings.Replace(data, "packages:", projects+"packages:", 1)
			if change {
				both = strings.ReplaceAll(both, second, first)
				if !peers {
					both = strings.Replace(both, "  child@3.0.0: {}\n  child@3.0.0: {}", "  child@3.0.0: {}", 1)
				}
				both = strings.TrimSuffix(both, "  child@"+first+": {}\n")
			}
			got = pnpmLock([]byte(both), true)
			if got.Status != lockRead || got.Skipped != 0 || len(got.Dependencies) != 4 {
				t.Fatal("lost importer link", peers, change)
			}
			places := map[string]bool{}
			for _, d := range got.Dependencies[2:] {
				if !d.Direct || d.Name != "child" {
					t.Fatal("lost direct edge")
				}
				places[d.InstanceKey] = true
			}
			if !places["apps/store/front>child"] || !places["apps/store/back>child"] {
				t.Fatal("importer location changed")
			}
		}
	}
}

func TestJSPnpmUnreachable(t *testing.T) {
	for _, row := range []string{"", "  orphan@1.0.0: {}\n"} {
		data := strings.Replace(pnpmGraph, "snapshots:", "  orphan@1.0.0: {}\nsnapshots:", 1) + row
		got := pnpmLock([]byte(data), true)
		if got.Status != StatusPartial || got.Skipped != 1 || len(got.Dependencies) != 3 {
			t.Fatal("unreachable entry affected reachable neighbors")
		}
	}
	for i, data := range []string{
		strings.Replace(pnpmGraph, "      child: 3.0.0", "      child: 9.0.0", 1),
		strings.Replace(pnpmGraph, "  child@3.0.0: {}", "  child@3.0.0: broken", 1),
		strings.Replace(pnpmGraph, "  .:", "  ../store:", 1),
		strings.Replace(pnpmGraph, "  child@3.0.0: {}\nsnapshots:", "snapshots:", 1),
		pnpmGraph + "  child@3.0.0: {}\n",
	} {
		got := pnpmLock([]byte(data), true)
		if got.Status != lockInvalid || len(got.Dependencies) != 0 {
			t.Fatal("malformed lockfile accepted", i)
		}
	}
}

func TestJSProjectionIsolation(t *testing.T) {
	source := lockResult{Status: StatusPartial, Skipped: 1, DirectKnown: true, Dependencies: []dependency{
		{Name: "child", Version: "1", InstanceKey: "alias", Direct: true},
		{Name: "child", Version: "1"},
	}}
	key := strings.Repeat("a", 64)
	derive := func(string, string) (string, error) { return key, nil }
	verified := keyInstallations(source, "pnpm", derive)
	direct := keyInstallations(source, "pnpm", nil)
	if verified.Status != StatusPartial || verified.Skipped != 1 || len(verified.Dependencies) != 2 ||
		verified.Dependencies[0].InstanceKey != key || !verified.Dependencies[0].Duplicate {
		t.Fatal("lost proven installation")
	}
	if direct.Status != StatusPartial || direct.Skipped != 2 || len(direct.Dependencies) != 1 ||
		direct.Dependencies[0].InstanceKey != "" || direct.Dependencies[0].Direct || direct.Dependencies[0].Duplicate {
		t.Fatal("wrong fallback")
	}
	if source.Dependencies[0].InstanceKey != "alias" || source.Dependencies[0].Duplicate || source.Skipped != 1 {
		t.Fatal("modified shared input")
	}
}
