package pypi

import "github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"

func Slot() contract.Spec {
	return contract.ApplicationSlot(contract.Spec{
		Read:   read,
		Family: "pypi", Group: "applications", Kind: "lockfile", Target: "lockfile:pypi",
		Lockfiles: []contract.LockfilePattern{
			{Kind: "poetry", Pattern: "poetry.lock"},
			{Kind: "uv", Pattern: "uv.lock"},
			{Kind: "pipenv", Pattern: "Pipfile.lock"},
			{Kind: "requirements", Pattern: "requirements*.txt"},
			{Kind: "pypi", Pattern: ".venv/lib/python3.*/site-packages/*.dist-info/METADATA"},
			{Kind: "pypi", Pattern: "venv/lib/python3.*/site-packages/*.dist-info/METADATA"},
		},
		Dirs: []string{
			"@app",
			"@app/.venv/lib",
			"@app/venv/lib",
			"@app/.venv/lib/python3.*/site-packages",
			"@app/venv/lib/python3.*/site-packages",
		},
	})
}
