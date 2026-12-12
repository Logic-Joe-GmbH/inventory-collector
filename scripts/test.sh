#!/bin/sh
# Formatting, vet, all tests, and the bait test once more by name so that its
# result is visible on its own.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
exec "${here}/go.sh" sh -eu -c '
  unformatted="$(gofmt -l .)"
  if [ -n "${unformatted}" ]; then echo "gofmt: ${unformatted}"; exit 1; fi
  go vet ./...
  go test -count=1 ./...
  go test -count=1 -run "^TestBait" -v ./internal/app
'
