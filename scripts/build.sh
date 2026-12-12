#!/bin/sh
# Builds the static binaries for Linux amd64 and arm64, the collector's own
# bill of materials, the files of the installation and the checksums of all of them
# into dist (scripts/build-in-image.sh). Reproducible: fixed image, no
# network, -trimpath, no build id, no VCS stamp.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
exec "${here}/go.sh" sh -eu -c '
  sh scripts/build-in-image.sh
  ls -l dist
  cat dist/SHA256SUMS
'
