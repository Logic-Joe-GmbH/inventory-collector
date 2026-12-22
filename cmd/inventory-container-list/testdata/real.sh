#!/bin/sh
# Use a disposable test host. No external Docker socket,
# test data, network or host directories mounted in the disposable machine.
set -eu
CDPATH= cd -P "$(dirname "$0")/../../.."
probe=cmd/inventory-container-list/testdata
prefix=c5a-$(date +%s)-$$
scripts/go.sh go build -o .cache/c5a ./cmd/inventory-container-list
machine() (
name=$prefix-${1%%.*}
docker build -q --build-arg BASE="$1" -t "$name:probe" - < "$probe/Dockerfile"
cid=
cleanup() {
  if [ -n "$cid" ]; then docker rm -f "$cid"; fi
  docker image rm "$name:probe"
}
trap cleanup EXIT
cid=$(docker run -d --name "$name" --privileged --network none --cgroupns=private \
  --tmpfs /run:mode=755 --tmpfs /run/lock --tmpfs /var/lib/docker:exec --tmpfs /var/lib/containerd:exec "$name:probe")
docker cp .cache/c5a "$cid:/usr/local/bin/inventory-container-list"
for ext in service timer; do
  docker cp "deploy/systemd/inventory-collector-containers.$ext" "$cid:/etc/systemd/system/"
done
docker cp "$probe/inside.sh" "$cid:/inside.sh"
docker cp "$probe/rights.py" "$cid:/rights.py"
docker exec "$cid" sh /inside.sh "$name" "$1"
)

if [ "$#" = 0 ]; then set -- 22.04 24.04; fi
result=0
for base in "$@"; do
  # Keep errexit active inside the subshell, even if the other VM failed.
  set +e
  (set -e; machine "$base")
  rc=$?
  set -e
  echo "ubuntu=$base exit=$rc"
  if [ "$rc" != 0 ]; then result=1; fi
done
exit "$result"
