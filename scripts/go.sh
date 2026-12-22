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

# GO_DOCKER_PLATFORM (for example linux/amd64) runs the image of another architecture, emulated
# where the machine has another one: the check that another machine builds the same bytes. It
# takes GO_DOCKER_IMAGE, the image of that platform by its own digest within the pinned image
# above: the pinned reference itself stays the image of the machine, for every other run on it
# (Docker keeps one platform per reference). Unset: the architecture of the machine.
if [ -n "${GO_DOCKER_PLATFORM:-}" ]; then
  case "${GO_DOCKER_IMAGE:-}" in
    "${IMAGE}" | *@sha256:*@* | "") echo "GO_DOCKER_PLATFORM needs GO_DOCKER_IMAGE, the image of that platform by its own digest, not ${IMAGE}" >&2; exit 2 ;;
    *@sha256:*) IMAGE="${GO_DOCKER_IMAGE}" ;;
    *) echo "GO_DOCKER_IMAGE must name an image by digest" >&2; exit 2 ;;
  esac
fi
exec docker run --rm --network none ${GO_DOCKER_PLATFORM:+--platform "${GO_DOCKER_PLATFORM}"} \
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
