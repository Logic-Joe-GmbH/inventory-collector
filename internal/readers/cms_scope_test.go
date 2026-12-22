package readers

import (
	"slices"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

func TestCMSSiteReaderScope(t *testing.T) {
	for _, automatic := range []bool{false, true} {
		cfg := config.Config{Collect: []string{"cms", "runtimes"}}
		if !automatic {
			cfg.Collect = append(cfg.Collect, "applications")
		}
		r := fixture(t, cfg)
		var invoked []string
		var lockErr error
		var allowed bool
		r.open = func(p Place, v *view) (root, error) {
			if p.application.Key == "site" && v.spec.Family == "drupal" {
				allowed = v.allow("/srv/site/composer.lock")
			}
			return fakeRoot{}, nil
		}
		r.slots = slices.DeleteFunc(r.slots, func(s contract.Spec) bool {
			return s.Family != "java" && s.Family != "jslock" && s.Family != "pypi" && s.Family != "drupal"
		})
		for i := range r.slots {
			family := r.slots[i].Family
			r.slots[i].Read = func(in contract.Input) contract.Result {
				if in.ApplicationKey == "site" {
					invoked = append(invoked, family)
					if family == "drupal" {
						lockErr = in.Files.WithFile(in.Application+"/composer.lock", contract.Limits{Read: 4}, func(contract.File) error { return nil })
					}
				}
				return contract.Result{Status: "absent"}
			}
		}
		place := Place{Slot: identity.Host, Applications: []Application{{Key: "site", Dir: "/srv/site", Discovered: true, CMSOnly: new(true)}}}
		if automatic {
			place.Applications[0].CMSOnly = nil
		}
		r.Run(t.Context(), place)
		if !automatic && !slices.Equal(invoked, []string{"drupal"}) {
			t.Fatal("configured CMS enabled another reader", invoked)
		}
		if allowed || lockErr != contract.ErrMasked {
			t.Fatal("CMS reader reached Composer lock")
		}
		if !automatic {
			invoked = nil
			place.Applications[0].CMSOnly = new(false)
			r.Run(t.Context(), place)
			if slices.Contains(invoked, "drupal") || !slices.Contains(invoked, "java") {
				t.Fatal("configured location granted CMS scope", invoked)
			}
		}
	}
}
