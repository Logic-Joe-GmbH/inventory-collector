#!/bin/sh
# The release tool stages the versioned manifest shared with ingest.
set -eu
cd "$(dirname "$0")/.."
version="$(cat VERSION)"
mkdir -p dist
programs=$(go run ./internal/tools/release stage "$version" dist)
for file in $programs; do
  GOOS=linux GOARCH="${file##*-}" go build -trimpath -buildvcs=false \
    -ldflags "-s -w -buildid= -X main.version=${version}" \
    -o "dist/$file" "./cmd/${file%-linux-*}"
done
printf "%s\n" "$version" > dist/VERSION
go run ./internal/tools/release "$version" dist
