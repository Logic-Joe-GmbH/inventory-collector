#!/bin/sh
# Only run in the disposable staging container.
set -eu
test -e /.dockerenv
mkdir /opt/changes
cd /opt/changes
if [ "$1" = fedora ]; then
    manager=dnf
    if ! command -v dnf >/dev/null; then manager=microdnf; fi
    "$manager" -y install systemd dnf5 >/dev/null
    # Download a signed distro package for the later offline install.
    if ! dnf -y install --downloadonly --destdir=/opt/changes tree >/dev/null || ! test -s ./tree-*.rpm; then
        dnf download tree
    fi
    test -s ./tree-*.rpm
    dnf clean all >/dev/null
    systemctl mask dnf-makecache.timer dnf5-makecache.timer
else
    export DEBIAN_FRONTEND=noninteractive
    apt-get -o Acquire::Retries=3 update -qq
    apt-get -y -qq install --no-install-recommends systemd systemd-sysv dbus >/dev/null
    if [ "$1" = 249 ]; then apt-get download hello; fi
    apt-get clean
    systemctl mask apt-daily.timer apt-daily-upgrade.timer
fi
if [ ! -e /sbin/init ]; then ln -s /usr/lib/systemd/systemd /sbin/init; fi
test -x /sbin/init
systemctl mask systemd-udevd.service systemd-udevd-control.socket systemd-udevd-kernel.socket \
    systemd-udev-trigger.service systemd-udev-settle.service systemd-modules-load.service \
    systemd-sysctl.service systemd-binfmt.service proc-sys-fs-binfmt_misc.automount \
    proc-sys-fs-binfmt_misc.mount systemd-timesyncd.service getty.target console-getty.service \
    systemd-firstboot.service systemd-hwdb-update.service >/dev/null 2>&1
printf '%s\n' '[Unit]' 'Description=Count inventory starts' '[Service]' 'Type=oneshot' \
    'ExecStart=/bin/sh /opt/changes/record' >/etc/systemd/system/inventory-collector.service
printf '%s\n' 'cd /opt/changes' 'date +%s >>runs' 'sleep "$(cat duration)"' 'exit "$(cat result)"' >record
: >runs
echo 0 >duration
echo 0 >result
