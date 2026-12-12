#!/bin/sh
# Records the build in dist as the release the platform offers: writes
# release.json (version and SHA256SUMS). Run build.sh first, then commit
# release.json together with the change of the collector.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
exec "${here}/go.sh" sh -eu -c 'go run ./internal/tools/release record "$(cat VERSION)" dist'
