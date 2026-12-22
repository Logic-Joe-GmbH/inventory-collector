#!/bin/sh
# Formatting, vet, all tests, and the bait test once more by name so that its
# result is visible on its own.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
# Only the module is mounted in the Go image. Ask git on the host, including
# new sources before git add, and keep file names NUL-separated to gofmt.
cd "$here/.."
mkdir -p .cache
list=$(mktemp .cache/gofmt.XXXXXX)
trap 'unlink "$list"' EXIT
git ls-files -z --cached --others --exclude-standard -- "*.go" > "$list"
"${here}/go.sh" bash -euo pipefail -c '
  sources() {
    while IFS= read -r -d "" file; do
      # A tracked file can already be gone or replaced by a directory.
      if [ -f "$file" ] && [ ! -L "$file" ]; then printf "%s\0" "./$file"; fi
    done < "$1"
  }
  unformatted="$(sources "$1" | xargs -0 -r gofmt -l)"
  if [ -n "${unformatted}" ]; then echo "gofmt: ${unformatted}"; exit 1; fi
  go vet ./...
  go test -count=1 ./...
  go test -count=1 -run "^TestBait" -v ./internal/app
' check-format "$list"
