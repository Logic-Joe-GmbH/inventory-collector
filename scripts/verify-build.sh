#!/bin/sh
# Proves that the build is reproducible: builds the binaries a second time from
# nothing (every package compiled again, in a build cache of its own that is
# emptied first) and compares them with dist/SHA256SUMS of build.sh.
# The pipeline of Logic Joe also builds on a second machine and compares.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
exec "${here}/go.sh" sh -eu -c '
  version="$(cat VERSION)"
  export GOCACHE=/src/collector/.cache/build-verify
  go clean -cache
  mkdir -p dist-verify
  for arch in amd64 arm64; do
    GOOS=linux GOARCH="${arch}" go build -a -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid= -X main.version=${version}" \
      -o "dist-verify/inventory-collector-linux-${arch}" ./cmd/inventory-collector
  done
  grep "inventory-collector-linux-" dist/SHA256SUMS > dist-verify/expected
  (cd dist-verify && sha256sum -c expected)
  echo "REPRODUCIBLE=yes"
'
