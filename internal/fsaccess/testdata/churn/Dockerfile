FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus docker.io \
      python3 iptables procps util-linux passwd findutils ca-certificates >/dev/null \
 && systemctl mask systemd-udevd.service systemd-udevd-control.socket systemd-udevd-kernel.socket systemd-udev-trigger.service \
      systemd-udev-settle.service systemd-modules-load.service systemd-sysctl.service systemd-binfmt.service \
      proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount systemd-timesyncd.service getty.target \
      console-getty.service systemd-firstboot.service systemd-hwdb-update.service
RUN mkdir -p /etc/docker && printf '%s\n' '{"storage-driver":"overlay2","features":{"containerd-snapshotter":false},"iptables":false,"bridge":"none"}' > /etc/docker/daemon.json
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
