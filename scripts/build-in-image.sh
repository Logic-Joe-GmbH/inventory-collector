#!/bin/sh
# The build itself, inside the fixed Go image (scripts/go.sh): run by build.sh on a
# workstation and in CI, and by the image of the ingest service of the platform, so
# that both produce the same bytes. Writes into dist/:
#   inventory-collector-linux-amd64, -arm64   static binaries, reproducible
#   inventory-collector.cdx.json              the collector's own bill of materials
#   install.sh, uninstall.sh                  installation on a server (install.sh carries the version)
#   inventory-collector.service, .timer,
#   inventory-collector-discover.service,
#   sysusers.d-inventory-collector.conf       systemd files, as in deploy/systemd
#   NOTICE                                    licensor and the licence of the Go standard library
#   SHA256SUMS                                checksums of all of the above
set -eu
cd "$(dirname "$0")/.."
version="$(cat VERSION)"
case "${version}" in
  *[!0-9A-Za-z.-]* | "") echo "VERSION is not a version: ${version}" >&2; exit 1 ;;
esac
mkdir -p dist
for arch in amd64 arm64; do
  GOOS=linux GOARCH="${arch}" go build -trimpath -buildvcs=false \
    -ldflags "-s -w -buildid= -X main.version=${version}" \
    -o "dist/inventory-collector-linux-${arch}" ./cmd/inventory-collector
done
cp deploy/systemd/inventory-collector.service deploy/systemd/inventory-collector.timer \
  deploy/systemd/inventory-collector-discover.service \
  deploy/systemd/sysusers.d-inventory-collector.conf deploy/install/uninstall.sh NOTICE dist/
sed "s/@VERSION@/${version}/" deploy/install/install.sh > dist/install.sh
printf "%s\n" "${version}" > dist/VERSION
go run ./internal/tools/release "${version}" dist
