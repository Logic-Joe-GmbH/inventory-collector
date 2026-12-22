package java

import (
	"bytes"
	"testing"

	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Link resolution belongs to contract.View. Test the two results visible
// to the family, including a sibling which must survive a denied link.
type links struct {
	*fixture
	err error
}

func (v links) WithFile(p string, limits contract.Limits, read func(contract.File) error) error {
	if p == "/app/app.jar" {
		if v.err != nil {
			return v.err
		}
		return read(fixtureFile{bytes.NewReader([]byte(v.files[p])), "/app/releases/1.2/app.jar", 42})
	}
	return v.fixture.WithFile(p, limits, read)
}

func TestApplicationLinks(t *testing.T) {
	jar := pack(t, pomName, pomData)
	for _, denied := range []error{nil, contract.ErrDenied, contract.ErrUnreadable, contract.ErrNotExist} {
		v := &fixture{dirs: map[string][]string{"/app": {"app.jar", "other.jar"}},
			files: map[string]string{"/app/app.jar": jar, "/app/other.jar": jar}}
		in := input(v, false)
		in.Application, in.Files = "/app", links{v, denied}
		got := read(in)
		if denied == nil {
			key, _ := in.Names.Instance("java", identity.Host, "/app/releases/1.2/app.jar")
			if got.Status != "read" || got.Skipped != 0 || len(got.Components) != 2 || got.Components[0].Properties[0].Value != string(key) {
				t.Fatal("lost release link")
			}
			continue
		}
		status, skipped := "partial", 1
		if denied == contract.ErrNotExist {
			status, skipped = "read", 0
		}
		if got.Status != status || got.Skipped != skipped || len(got.Components) != 1 {
			t.Fatal("wrong link classification")
		}
	}
}
