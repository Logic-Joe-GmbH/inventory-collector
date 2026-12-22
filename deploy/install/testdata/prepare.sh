#!/bin/sh
set -eu
test -e /.dockerenv
export DEBIAN_FRONTEND=noninteractive
# Use the signed base suite for the isolated 247 refusal test. Older
# security-update mirrors no longer serve the referenced bullseye packages.
if grep -q '^VERSION_CODENAME=bullseye' /etc/os-release; then
    printf '%s\n' 'deb http://deb.debian.org/debian bullseye main' >/etc/apt/sources.list
fi
apt-get -o Acquire::Retries=2 update -qq
if grep -q '^VERSION_CODENAME=bullseye' /etc/os-release; then
    # Match the userspace library to the exact systemd build in the base suite.
    base=$(apt-cache madison systemd | awk 'NR==1 {print $3}')
    test -n "$base"
    apt-get --allow-downgrades -y install --no-install-recommends "libsystemd0=$base" "libudev1=$base" systemd systemd-sysv dbus
else
    apt-get -y -qq install --no-install-recommends systemd systemd-sysv dbus openssh-client curl python3 shellcheck >/dev/null
fi
if grep -q '^VERSION_CODENAME=noble' /etc/os-release; then
    apt-get -y -qq install --no-install-recommends ansible-core ca-certificates openssl >/dev/null
fi
apt-get clean
systemctl mask apt-daily.timer apt-daily-upgrade.timer
if [ ! -e /sbin/init ]; then ln -s /usr/lib/systemd/systemd /sbin/init; fi
test -x /sbin/init
systemctl mask systemd-udevd.service systemd-udevd-control.socket systemd-udevd-kernel.socket \
    systemd-udev-trigger.service systemd-udev-settle.service systemd-modules-load.service \
    systemd-sysctl.service systemd-binfmt.service proc-sys-fs-binfmt_misc.automount \
    proc-sys-fs-binfmt_misc.mount systemd-timesyncd.service getty.target console-getty.service \
    systemd-firstboot.service systemd-hwdb-update.service >/dev/null 2>&1
