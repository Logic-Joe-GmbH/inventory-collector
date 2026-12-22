package detect

import (
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
)

func TestNoDiscoveredNameFallback(t *testing.T) {
	app := config.Application{Discovered: true, Service: "qzmark", Path: "/home/qzmark", Key: "1234567890abcdef"}
	c, _, _, _ := applicationComponent(nil, app, false)
	if c.Name != "" {
		t.Fatal("empty label was reconstructed")
	}
	for _, p := range c.Properties {
		if p.Name == PropApplicationLabel && p.Value != "" {
			t.Fatal("empty label was reconstructed as a property")
		}
	}
}
