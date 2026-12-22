#!/bin/sh
# Separate, empty 255 guest only. Sign the instrumented delivery here, as in inside.sh.
set -eu
test -e /.dockerenv
set -- /sys/class/net/*
test "$#" = 1
test "$1" = /sys/class/net/lo
test ! -e /etc/inventory-collector
test ! -L /etc/inventory-collector
cd /opt/delivery
case "$(timeout 90 systemctl is-system-running --wait || :)" in
    running|degraded) ;;
    *) exit 1 ;;
esac
manager=$(systemctl show --property=Version --value)
test "${manager%%.*}" = 255
install -m 755 /opt/tests/curl.sh /usr/bin/curl
umask 077
printf 'smi_%016d_%043d\n' 0 1 >/opt/token
ssh-keygen -q -t ed25519 -N '' -f /opt/disposable
awk '{print "collector-release namespaces=\042secmon-collector-release\042 " $1 " " $2}' /opt/disposable.pub >/opt/allowed
# Stop before enrollment, then after writing the credential but before service startup.
# shellcheck disable=SC2016
sed -i 's/^# Schritt \(9\|10\)$/if [ "$(cat \/run\/stop)" = \1 ]; then exit 88; fi/' install.sh
awk '{print $2}' SHA256SUMS >/opt/files
xargs sha256sum </opt/files >SHA256SUMS
ssh-keygen -q -Y sign -f /opt/disposable -n secmon-collector-release SHA256SUMS
echo 9 >/run/stop
rc=0
sh install.sh --platform https://localhost --sums-sha256 "$(sha256sum SHA256SUMS | cut -d' ' -f1)" \
    --allowed-signers /opt/allowed --token-file /opt/token --collect '' >/dev/null 2>&1 || rc=$?
test "$rc" = 88
python3 /opt/tests/handoff.py installer
