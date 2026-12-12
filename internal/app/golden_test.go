package app

import (
	"bytes"
	"os"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/testhost"
)

// The output of print for the sample system is the contract with the
// platform: the platform reads the same bytes in its own tests.
// UPDATE_GOLDEN=1 rewrites the file.
func TestPrintGolden(t *testing.T) {
	host := testhost.Build(t, "https://ingest.example.test")
	run := newInvocation(host, nil, "print")
	if code := Run(run.env); code != exitOK {
		t.Fatalf("print failed with %d: %s", code, run.stderr)
	}
	golden := testhost.Testdata("print.golden.json")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(golden, run.stdout.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(run.stdout.Bytes(), want) {
		t.Errorf("the output of print differs from %s (UPDATE_GOLDEN=1 rewrites it):\n%s", golden, run.stdout)
	}

	// print --pretty shows the same content, indented.
	pretty := newInvocation(host, nil, "print", "--pretty")
	if code := Run(pretty.env); code != exitOK {
		t.Fatalf("print --pretty failed: %s", pretty.stderr)
	}
	var compact bytes.Buffer
	if err := jsonCompact(&compact, pretty.stdout.Bytes()); err != nil || !bytes.Equal(append(compact.Bytes(), '\n'), want) {
		t.Errorf("print --pretty does not show the same content")
	}
	// print leaves no trace: no state, no log.
	for _, path := range []string{host.LogFile, host.StateFile} {
		if _, err := os.Stat(path); err == nil {
			t.Errorf("print wrote %s", path)
		}
	}
}
