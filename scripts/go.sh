#!/bin/sh
# Runs a command in the fixed Go image. Used by test.sh and build.sh, on a
# workstation and in the pipeline alike: the image is pinned by
# digest, the network is off (the module has no dependencies to fetch), and the
# caches live in .cache beside the module, not in a Docker volume. Only the
# directory of the module is mounted, at /src/collector, wherever it lies.
set -eu

IMAGE='golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f'

collector="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "${collector}/.cache/build" "${collector}/.cache/mod" "${collector}/.cache/tmp"
# ssh-keygen (the check of the release signature, its tests) stops when the user it runs as
# has no entry in /etc/passwd; the container runs as the caller's id, which the image does
# not know. The build itself does not read the file.
printf 'root:x:0:0:root:/root:/bin/sh\nbuild:x:%s:%s:build:/src/collector/.cache/tmp:/bin/sh\n' \
  "$(id -u)" "$(id -g)" > "${collector}/.cache/passwd"

exec docker run --rm --network none \
  --user "$(id -u):$(id -g)" \
  --volume "${collector}/.cache/passwd:/etc/passwd:ro" \
  --volume "${collector}:/src/collector" \
  --workdir /src/collector \
  --env HOME=/src/collector/.cache/tmp \
  --env GOCACHE=/src/collector/.cache/build \
  --env GOMODCACHE=/src/collector/.cache/mod \
  --env GOFLAGS=-mod=readonly \
  --env GOTOOLCHAIN=local \
  --env GOPROXY=off \
  --env CGO_ENABLED=0 \
  --env UPDATE_GOLDEN="${UPDATE_GOLDEN:-}" \
  "${IMAGE}" "$@"
