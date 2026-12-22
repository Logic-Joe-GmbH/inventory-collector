ARG BASE=24.04
FROM ubuntu:24.04 AS plugins
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends docker-compose-v2 docker-buildx >/dev/null \
 && mkdir /plugins && cp "$(dpkg -L docker-compose-v2 | grep '/cli-plugins/docker-compose$')" "$(dpkg -L docker-buildx | grep '/cli-plugins/docker-buildx$')" /plugins/

FROM ubuntu:$BASE
ARG BASE
ENV DEBIAN_FRONTEND=noninteractive
COPY --from=plugins /plugins/ /usr/local/lib/docker/cli-plugins/
RUN if [ "$BASE" = 22.04 ]; then extra="policykit-1"; else extra="docker.io polkitd pkexec"; fi \
 && apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus busybox-static jq curl iptables python3 ca-certificates $extra >/dev/null \
 && if [ "$BASE" = 22.04 ]; then \
      curl -fsSL "https://download.docker.com/linux/static/stable/$(uname -m)/docker-28.0.4.tgz" -o /tmp/engine.tgz \
      && tar -xzf /tmp/engine.tgz -C /usr/local/bin --strip-components=1 && groupadd -r docker; fi \
 && systemctl mask systemd-udevd.service systemd-udevd-control.socket systemd-udevd-kernel.socket systemd-udev-trigger.service systemd-udev-settle.service systemd-modules-load.service systemd-sysctl.service systemd-binfmt.service proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount systemd-timesyncd.service getty.target console-getty.service systemd-firstboot.service docker.socket docker.service \
 && groupadd -r inventory-container-read && useradd -r -M -g inventory-container-read -s /usr/sbin/nologin inventory-collector-containers
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
