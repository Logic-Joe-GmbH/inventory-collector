#!/bin/sh
# Fails when release.json does not describe the build in dist (run
# build.sh first). CI runs it after the build; the image of the ingest service runs the same
# check on its own build. A change of the collector is a new release: record it
# with scripts/record-release.sh and commit release.json.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
exec "${here}/go.sh" sh -eu -c 'go run ./internal/tools/release check "$(cat VERSION)" dist'
