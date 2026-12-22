#!/bin/sh
set -eu
case "$1" in c5a-*) test -e /.dockerenv && test "$(cat /proc/1/comm)" = systemd || exit 1;; *) exit 1;; esac
for i in $(seq 1 60); do case "$(systemctl is-system-running || :)" in running|degraded) break;; esac; sleep 1; done
unit=inventory-collector-containers
out=/var/lib/$unit/containers.v2.json
trap 'if [ "$?" != 0 ]; then journalctl -u "$unit" -u c5a-engine -n 25 --no-pager -o cat; fi' EXIT
empty=/usr/local/lib/inventory-collector/empty-containers-run
install -d -m 0755 "$empty" "$empty/systemd" "$empty/systemd/incoming"
install -m 0644 /dev/null "$empty/docker.sock"
check_source() {
  for directory in "$empty" "$empty/systemd" "$empty/systemd/incoming"; do
    test "$(stat -c '%u:%g:%a' "$directory")" = 0:0:755
  done
  test -f "$empty/docker.sock"
  test "$(stat -c '%u:%g:%a:%s' "$empty/docker.sock")" = 0:0:644:0
  test "$(find "$empty" -mindepth 1 | wc -l)" -eq 3
  echo "source verified: $empty"
}
check_source
systemctl daemon-reload
systemctl --version | head -1
systemctl show "$unit.service" -p PrivateIPC -p TemporaryFileSystem -p BindReadOnlyPaths -p SupplementaryGroups
test "$(systemctl show --value -p PrivateIPC "$unit.service")" = yes
extra=
if [ "$2" = 24.04 ]; then
  systemctl start containerd
  extra=--containerd=/run/containerd/containerd.sock
fi
printf '%s' '{"features":{"containerd-snapshotter":false},"storage-driver":"vfs","iptables":false,"ip6tables":false,"bridge":"none"}' >/run/daemon.json
systemd-run -q --unit=c5a-engine -p Delegate=yes "$(command -v dockerd)" --config-file=/run/daemon.json $extra
for i in $(seq 1 90); do docker info >/dev/null 2>&1 && break; sleep .5; done
versions="$(systemctl --version | awk 'NR==1 {print $2}')-$(docker version --format '{{.Server.Version}}')"
echo "systemd-docker=$versions"
case "$2/$versions" in 22.04/249-28.0.4|24.04/255-29.*) ;; *) exit 1 ;; esac
docker compose version
mkdir /probe
cd /probe
cp /bin/busybox .
printf '%s\n' 'FROM scratch' 'COPY busybox /busybox' 'CMD ["/busybox","sleep","3600"]' > Dockerfile
docker build --network none -t "$1-plain:1" -q .
printf '%s\n' "name: $1" 'services:' '  web:' '    build: .' "    image: $1-app:1" '    network_mode: none' \
  '  worker:' "    image: $1-app:1" '    network_mode: none' '    depends_on: [web]' >compose.yaml
docker compose build
docker compose up -d --scale web=2
docker compose run -d --no-deps web
docker run -d --network none --name "$1-plain" "$1-plain:1"
short=$(docker image inspect "$1-plain:1" --format '{{.Id}}' | cut -c8-19)
docker run -d --network none --name "$1-short" "$short"
docker run -d --network none --name "$1-inherited" "$1-app:1"
printf 'FROM %s-plain:1\nLABEL com.docker.compose.project=foreign com.docker.compose.service=web com.docker.compose.config-hash=%064d com.docker.compose.container-number=1 coolify.databaseUuid=other\n' "$1" 1 | docker build -q -t "$1-foreign:1" -
docker run -d --network none --name "$1-foreign" "$1-foreign:1"
docker ps --format '{{.Names}} {{.Status}}'
docker image inspect "$1-app:1" | jq -e --arg p "$1" '.[0].Config.Labels | .["com.docker.compose.project"]==$p and .["com.docker.compose.service"]=="web"'
stat -c '%U %G %a' /run/docker.sock
# Only fixed fields of our own synthetic fixtures. In particular distinguish
# an omitted image Labels field from an empty object or explicit null.
curl -fsS --unix-socket /run/docker.sock http://docker/containers/json | jq -c '.[] | [.Image, (.Id|length), (.ImageID|length), (.Labels|type), (.Labels|with_entries(select(.key|test("project$|service$|oneoff$|container-number$|config-hash$"))))]'
for image in "$1-app:1" "$1-plain:1" "$1-foreign:1"; do
  image_id=$(docker image inspect "$image" --format '{{.Id}}')
  curl -fsS --unix-socket /run/docker.sock "http://docker/images/$image_id/json" | jq -c '.Config | [type, has("Labels"), (.Labels | type), (.Labels | keys?)]'
done
outside() {
  id "$unit"
  ! id -nG "$unit" | grep -qw docker || exit 1
  runuser -u "$unit" -- test ! -w /run/docker.sock
  runuser -u "$unit" -- test -S /run/dbus/system_bus_socket
  runuser -u "$unit" -- sh -c 'pkcheck --action-id org.freedesktop.systemd1.manage-units --process $$ || echo "pkcheck=$?"'
}
outside
systemd-analyze verify /etc/systemd/system/$unit.service /etc/systemd/system/$unit.timer
systemctl start "$unit"
stat -c '%U %G %a' /var/lib/$unit "$out"
jq '[.instances[].identity] | group_by(.) | map({identity:.[0],copies:length})' "$out"
jq -e --arg p "$1" '.status=="complete" and .count==8 and
  ([.instances[] | select(.identity.kind=="compose" and .identity.project==$p) | .identity.role] | sort)==["web","web","worker"] and
  ([.instances[] | select(.identity.reason=="compose_oneoff")] | length)==1 and
  ([.instances[] | select(.identity.kind=="identity_unknown")] | length)==5 and
  ([.instances[] | select(.image_scope=="unnamed" and .image=="")] | length)==1 and
  ([.instances[] | select(.identity.kind=="compose" and .name_verified)] | length)==3 and
  ([.instances[] | select(.identity.kind=="compose") | .image_id] | unique | length)==1' "$out"
# Same sandbox, different executable. Compare with the fixture host's live
# socket inventory and IPC namespace without sending application data.
cp /proc/net/unix /host-sockets
readlink /proc/self/ns/ipc >/host-ipc
sed 's|^ExecStart=.*|ExecStart=/usr/bin/python3 -I -S /rights.py|' /etc/systemd/system/$unit.service >/run/systemd/system/c5a-rights.service
systemctl daemon-reload
systemctl start c5a-rights || { journalctl -u c5a-rights --no-pager; exit 1; }
journalctl -u c5a-rights -o cat --no-pager
outside
gen=$(jq -r .generation "$out")
systemctl start "$unit.timer"
sleep 4
systemctl show "$unit.timer" -p TimersMonotonic
jq -e --arg gen "$gen" '.generation!=$gen and .status=="complete"' "$out"
check_source
