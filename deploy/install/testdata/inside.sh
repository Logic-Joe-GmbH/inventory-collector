#!/bin/sh
# sed expressions are injected into the isolated script, never expanded here.
# shellcheck disable=SC2016
set -eu
test -e /.dockerenv
cd /opt/delivery
etc=/etc/inventory-collector
found=/var/lib/inventory-collector-discovery
lib=/usr/local/lib/inventory-collector
units=/etc/systemd/system
gate=$etc/discovery-migration.pending
main=inventory-collector
for i in $(seq 1 90); do
    case "$(systemctl is-system-running 2>/dev/null || :)" in running|degraded) break ;; esac
    test "$i" -lt 90
    sleep 1
done
trap 'rc=$?; if [ "$rc" != 0 ]; then
    echo "FAILED $1"
    if [ -f /run/result ]; then tail -n 8 /run/result; fi
    journalctl -u inventory-collector-discover.service -b -n 6 --no-pager -o cat || :
    systemctl show -p Result inventory-collector-discover-check.service inventory-collector-discover.service || :
fi' EXIT
sign() {
    awk '{print $2}' SHA256SUMS > /opt/files
    xargs sha256sum </opt/files >SHA256SUMS
    rm -f SHA256SUMS.sig
    ssh-keygen -q -Y sign -f /opt/disposable -n secmon-collector-release SHA256SUMS
}
run() {
    # Repeated fault injection starts the checker several times per second.
    if [ -f "$units/$main-discover-check.service" ]; then systemctl reset-failed; fi
    sh install.sh --platform https://localhost --sums-sha256 "$(sha256sum SHA256SUMS | cut -d' ' -f1)" \
        --allowed-signers /opt/allowed --token-file /opt/token --yes "$@" >/run/result 2>&1
}
refuse() {
    if run "$@"; then echo "unexpected success"; exit 1; fi
    grep -q '^Abbruch:' /run/result
}
halt_at() {
    echo "$1" >/run/stop
    shift
    rc=0
    run "$@" || rc=$?
    rm -f /run/stop
    test "$rc" = 88
}
# Interrupt the signed test copy between a filesystem change and its next
# receipt or daemon-reload. Never add fault switches to shipped scripts.
interrupt_removal() {
    echo "$2" >/run/stop
    rc=0
    if [ "$1" = disable ]; then
        run --collect '' || rc=$?
    else
        sh uninstall.sh --yes >/run/result 2>&1 || rc=$?
    fi
    unlink /run/stop
    echo "$1 interrupted after $2 (rc=$rc)"
    test "$rc" = 88
    test -f "$gate"
    if systemctl is-active --quiet "$main.timer"; then exit 1; fi
    if systemctl is-active --quiet "$main-containers.timer"; then exit 1; fi
}
reject_removal() {
    if [ "$1" = disable ]; then
        refuse --collect ''
    else
        if sh uninstall.sh --yes >/run/result 2>&1; then exit 1; fi
        grep -q '^Abbruch:' /run/result
    fi
    test -f "$gate"
}
interrupt_list() {
    tree=$lib/empty-containers-run
    interrupt_removal "$1" "$tree/docker.sock"
    test ! -e "$tree/docker.sock"
    ln -s /run/docker.sock "$tree/docker.sock"
    reject_removal "$1"
    test -L "$tree/docker.sock"
    unlink "$tree/docker.sock"
    touch "$tree/docker.sock"
    chmod 0644 "$tree/docker.sock"
    reject_removal "$1"
    test -f "$tree/docker.sock"
    unlink "$tree/docker.sock"
    interrupt_removal "$1" "$tree/systemd/incoming"
    touch "$tree/systemd/other"
    reject_removal "$1"
    test -f "$tree/systemd/other"
    unlink "$tree/systemd/other"
    chown "$main" "$tree/systemd"
    reject_removal "$1"
    chown root "$tree/systemd"
    interrupt_removal "$1" "$tree/systemd"
    interrupt_removal "$1" "$tree"
    interrupt_removal "$1" "$main-containers.service"
    ln -s /dev/null "$units/$main-containers.service"
    reject_removal "$1"
    test -L "$units/$main-containers.service"
    unlink "$units/$main-containers.service"
    interrupt_removal "$1" "$main-containers.timer"
    interrupt_removal "$1" helper
    touch /usr/local/bin/inventory-container-list
    reject_removal "$1"
    test -f /usr/local/bin/inventory-container-list
    unlink /usr/local/bin/inventory-container-list
    interrupt_removal "$1" user
    test -S /run/docker.sock
    echo "PASS $1 list checkpoints and foreign objects"
}
blocked() {
    test -f "$gate"
    cmp "$main-discover.service" "$units/$main-discover.service"
    test "$(systemctl show "$main-discover.service" -p User --value)" = inventory-discovery
    systemctl show "$main-discover.service" -p Requires --value | grep -qw "$main-discover-check.service"
    for trigger in "$main.timer" "$main-changed.path" "$main-changed.timer"; do
        if systemctl is-active --quiet "$trigger"; then exit 1; fi
        if test -L "$units/timers.target.wants/$trigger" || test -L "$units/multi-user.target.wants/$trigger"; then exit 1; fi
    done
    if systemctl is-active --quiet "$main-discover.service"; then exit 1; fi
}
unchanged() {
    # All persistent regular files and metadata. Exclude the kernel, transient
    # state, the journal and the changing timestamp of systemd's random seed.
    find / -xdev ! -path '/var/log/journal/*' ! -path '/var/lib/systemd/random-seed' -printf '%p %m %u %g %l\n' | sort | sha256sum
    find / -xdev -type f ! -path '/var/log/journal/*' ! -path '/var/lib/systemd/random-seed' -print0 | sort -z | xargs -0 sha256sum | sha256sum
}
case "$1" in
prepare)
    manager=$(systemctl show --property=Version --value)
    test "${manager%%.*}" = "$2"
    echo "manager $manager"
    if [ "$2" = 255 ]; then
        if LC_ALL=C.UTF-8 shellcheck -f gcc /opt/build.sh install.sh uninstall.sh /opt/tests/*.sh; then
            echo SHELLCHECK_OK
        else
            touch /opt/lint-failure
        fi
    fi
    if [ "$2" = 247 ]; then
        printf 'placeholder\n' >/opt/token
        printf 'unused\n' > SHA256SUMS
        exit 0
    fi
    cp /usr/bin/curl /opt/real-curl
    install -m 755 /opt/tests/curl.sh /usr/bin/curl
    printf 'smi_%016d_%043d\n' 0 1 >/opt/token
    chmod 600 /opt/token
    ssh-keygen -q -t ed25519 -N '' -f /opt/disposable
    awk '{print "collector-release namespaces=\042secmon-collector-release\042 " $1 " " $2}' /opt/disposable.pub >/opt/allowed
    # Start a harmless sender, without a remote platform. Instrument only
    # the test copy, before signing, to interrupt at every phase boundary.
    sed -i 's|^ExecStart=.*|ExecStart=/bin/true|' inventory-collector.service
    sed -i 's/^# Schritt \([0-9]*\)$/if [ "$(cat \/run\/stop 2>\/dev\/null)" = \1 ]; then exit 88; fi/' install.sh
    sed -i '
        /^fail() /a fault() { if [ "$(cat /run/stop 2>/dev/null)" = "$1" ]; then exit 88; fi; }
        /clear_file "$leaf" 0$/a fault "$leaf"
        /remove_dir "$leaf"$/a fault "$leaf"
        /^            forget "$UNITS\/$unit"$/a fault "$unit"
        /^        forget "$LIST"$/a fault helper
        /^        userdel /a fault user
        /setup remove /a fault output
    ' uninstall.sh
    sign
    cp install.sh /opt/baseline
    unchanged >/run/before
    refuse --collect php
    unchanged >/run/after
    cmp /run/before /run/after
    sed -i 's/^version=$(systemctl show .*/version=unknown/' install.sh
    unchanged >/run/before
    refuse
    grep -q SSH /run/result
    unchanged >/run/after
    cmp /run/before /run/after
    for bad in '' 248-79.el9_9.1.alma.1 252- 252-foo 252.3junk 252..1 '252 249' '252-79.el9/7'; do
        sed "s@^version=\$(systemctl show .*@version='$bad'@" /opt/baseline >install.sh
        unchanged >/run/before
        refuse
        grep -q SSH /run/result
        unchanged >/run/after
        cmp /run/before /run/after
    done
    for good in 249 249.11-0ubuntu3.17 252-79.el9_9.1.alma.1 252.38-1~deb12u1; do
        sed "s@^version=\$(systemctl show .*@version='$good'@" /opt/baseline >install.sh
        halt_at 1
    done
    echo 'PASS manager version suffix and rejection before changes'
    sed '/^legacy=no$/i echo "$work" >/run/staging; touch "$work/unrelated"; mkdir "$work/foreign"; ln -s /opt/token "$work/token.new"; exit 88' /opt/baseline >install.sh
    sign
    halt_at cleanup
    staging=$(cat /run/staging)
    test -f "$staging/unrelated"
    test -L "$staging/token.new"
    test -d "$staging/foreign"
    test ! -e "$staging/install.sh"
    unlink "$staging/unrelated"
    unlink "$staging/token.new"
    rmdir "$staging/foreign" "$staging"
    echo 'PASS scoped cleanup'
    cp /opt/baseline install.sh
    sign
    if [ "$2" = 255 ]; then
        # A mutation is caught only when the corresponding invariant fails.
        sed -i '/^version=$(systemctl show/c touch /etc/.early-change; version=unknown' install.sh
        unchanged >/run/before
        refuse
        unchanged >/run/after
        if cmp -s /run/before /run/after; then exit 1; fi
        test -f /etc/.early-change
        unlink /etc/.early-change
        echo 'MUTATION caught late version rejection'
        cp /opt/baseline install.sh
    fi
    ;;
reject)
    unchanged >/run/before
    refuse
    grep -q SSH /run/result
    unchanged >/run/after
    cmp /run/before /run/after
    echo 'PASS systemd 247 unchanged'
    ;;
fresh)
    useradd --system --no-create-home --shell /usr/sbin/nologin inventory-discovery
    refuse
    test ! -e "$etc"
    sed -i '/^check_user "\$DISC"/c :' install.sh
    sign
    halt_at 3
    if test ! -e "$etc"; then exit 1; fi
    echo 'MUTATION caught foreign account'
    userdel inventory-discovery
    cp /opt/baseline install.sh
    sign
    groupadd --system inventory-discovery-read
    refuse
    groupdel inventory-discovery-read
    ln -s /etc "$lib"
    refuse
    unlink "$lib"
    for n in 1 2 3 4 5 6 7 8; do
        if [ "$n" = 7 ]; then
            sed -i '/^migration prepare/a unlink "$GATE"' install.sh
            sign
            halt_at 7
            if test -f "$gate"; then exit 1; fi
            echo 'MUTATION caught premature gate removal'
            cp /opt/baseline install.sh
            sign
        fi
        echo "interrupt $n"
        halt_at "$n" --collect tools --no-names
        if [ "$n" -ge 4 ]; then test -f "$gate"; fi
    done
    test "$(stat -c %U "$found/salt")" = inventory-discovery
    test "$(stat -c %U "$found")" = root
    sha256sum "$found/salt" >/opt/salt
    ;;
resume)
    test -f "$gate"
    for n in 9 10 11 12 13; do
        echo "interrupt $n"
        halt_at "$n" --collect tools --no-names
        if [ "$n" -lt 12 ]; then test -f "$gate"; else test ! -e "$gate"; fi
    done
    run
    journalctl -u inventory-collector-discover.service -b -n 8 --no-pager -o cat
    sha256sum -c /opt/salt
    grep -q '"no_names":true' "$etc/config.json"
    test -d "$lib/empty-run/systemd/incoming"
    test ! -e "$lib/empty-containers-run"
    systemctl is-enabled "$main.timer" "$main-changed.path"
    echo 'PASS restart and resume'
    ;;
automation)
    sha256sum "$etc/token" >/opt/token.sum
    python3 /opt/tests/automation.py
    sha256sum -c /opt/token.sum
    echo 'PASS cloud-init and Ansible'
    ;;
update)
    sha256sum "$etc/token" >/opt/token.sum
    echo '[Service]' > "$units/$main.service.d/local.conf"
    cp "$units/$main.timer" /opt/timer
    echo '# operator' >> "$units/$main.timer"
    refuse
    grep -q Drop-in /run/result
    cp /opt/timer "$units/$main.timer"
    touch "$lib/empty-run/systemd/incoming/other"
    refuse
    test -f "$lib/empty-run/systemd/incoming/other"
    unlink "$lib/empty-run/systemd/incoming/other"
    touch "$units/$main-containers.timer"
    run --collect containers --names
    test -f "$units/$main-containers.timer"
    unlink "$units/$main-containers.timer"
    groupadd --system docker
    python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.bind("/run/docker.sock")'
    run
    test -f "$lib/empty-containers-run/docker.sock"
    test -S /run/docker.sock
    systemctl is-enabled "$main-containers.timer"
    interrupt_list disable
    run --collect ''
    test ! -e "$lib/empty-containers-run"
    test ! -e "$units/$main-containers.timer"
    test -S /run/docker.sock
    grep -q '"collect":\[\]' "$etc/config.json"
    grep -q '"no_names":false' "$etc/config.json"
    sha256sum -c /opt/token.sum /opt/salt
    run --collect containers
    systemctl is-enabled "$main-containers.timer"
    test -f "$lib/empty-containers-run/docker.sock"
    echo 'PASS choices, foreign timer and Docker'
    ;;
remove)
    ln -s /run "$lib/empty-run/other"
    if sh uninstall.sh --yes; then exit 1; fi
    test -L "$lib/empty-run/other"
    unlink "$lib/empty-run/other"
    ln "$lib/empty-containers-run/docker.sock" /opt/linked
    if sh uninstall.sh --yes; then exit 1; fi
    unlink /opt/linked
    interrupt_removal remove output
    interrupt_list remove
    interrupt_removal remove "$lib/empty-run/systemd/incoming"
    mv "$lib/empty-run/systemd" /opt/original
    mkdir -m 755 "$lib/empty-run/systemd"
    reject_removal remove
    rmdir "$lib/empty-run/systemd"
    mv /opt/original "$lib/empty-run/systemd"
    mv "$etc/.installation/empty-run" /opt/receipt
    reject_removal remove
    mv /opt/receipt "$etc/.installation/empty-run"
    interrupt_removal remove "$lib/empty-run/systemd"
    interrupt_removal remove "$lib/empty-run"
    for target in files accounts; do
        sed "/^    phase $target$/a exit 88" uninstall.sh >/opt/interrupted
        rc=0
        sh /opt/interrupted --yes || rc=$?
        test "$rc" = 88
    done
    sh uninstall.sh --yes
    sh uninstall.sh --yes
    test -f "$units/$main.service.d/local.conf"
    test -S /run/docker.sock
    getent group docker >/dev/null
    for target in "$etc" "$lib" "$found" "/usr/local/bin/$main" "$units/$main.service" "$units/$main-changed.path"; do test ! -e "$target"; done
    for account in "$main" inventory-discovery "$main-containers"; do if getent passwd "$account"; then exit 1; fi; done
    for group in "$main" inventory-discovery-read inventory-container-read; do if getent group "$group"; then exit 1; fi; done
    echo 'PASS uninstall'
    ;;
legacy)
    # Match the 0.4.2 install modes even when docker exec inherited umask 0000.
    umask 022
    mkdir -p "$units/$main.service.d"
    echo '[Service]' > "$units/$main.service.d/local.conf"
    mkdir -p "$etc" /etc/sysusers.d
    chmod 755 "$etc"
    cp legacy/sysusers.d-inventory-collector.conf /etc/sysusers.d/inventory-collector.conf
    systemd-sysusers /etc/sysusers.d/inventory-collector.conf
    cp legacy/*.service legacy/*.timer "$units/"
    install -m 755 legacy/inventory-collector /usr/local/bin/inventory-collector
    mkdir -p "$found/gen-1234567890abcdef/0123456789abcdef"
    chmod 2750 "$found"
    chgrp "$main" "$found"
    head -c 32 /dev/urandom > "$found/salt"
    chmod 600 "$found/salt"
    touch "$found/gen-1234567890abcdef/0123456789abcdef/composer.lock" "$found/gen-1234567890abcdef/applications.json"
    ln -s gen-1234567890abcdef "$found/current"
    install -o "$main" -g "$main" -m 600 /opt/token "$etc/token"
    printf '{"host_label":"test","platform_url":"https://localhost","token_file":"/etc/inventory-collector/token"}\n' >"$etc/config.json"
    chmod 0644 "$etc/config.json"
    install -d -o "$main" -g "$main" -m 750 /var/lib/inventory-collector
    touch /var/lib/inventory-collector/containers.tsv
    printf '{"sequence":42}\n' > /var/lib/inventory-collector/state.json
    printf '[Timer]\nOnActiveSec=1h\n' > "$units/$main-containers.timer"
    chown "$main:$main" /var/lib/inventory-collector/state.json
    sha256sum "$units/$main.service.d/local.conf" "$etc/config.json" "$etc/token" "$found/salt" /var/lib/inventory-collector/state.json /var/lib/inventory-collector/containers.tsv "$units/$main-containers.timer" > /opt/saved
    mkdir -p "$units/$main-discover.service.d"
    printf '[Service]\n# local\n' >"$units/$main-discover.service.d/local.conf"
    sha256sum "$units/$main-discover.service.d/local.conf" >/opt/dropin
    systemctl daemon-reload
    systemctl enable --now "$main.timer"
    systemctl start --no-block "$main-discover.service"
    halt_at 4
    blocked
    sha256sum -c /opt/dropin
    if systemctl start "$main-discover.service"; then exit 1; fi
    echo 'PASS interrupted legacy retirement before ownership change'
    ln -s /etc "$found/other"
    refuse
    test -L "$found/other"
    unlink "$found/other"
    mv "$found/salt" /opt/original-salt
    refuse
    grep -q 'Salz fehlt' /run/result
    test ! -e "$found/salt"
    test -f "$gate"
    mv /opt/original-salt "$found/salt"
    echo 'PASS missing salt and recovery from backup'
    halt_at 8
    test -f "$gate"
    test "$(stat -c %U "$found/salt")" = inventory-discovery
    test "$(stat -c %U "$found")" = root
    refuse
    grep -q 'Startprüfung A fehlgeschlagen' /run/result
    grep -q 'separat gestartetes run' /run/result
    grep -q 'discovery_check_failed$' "$etc/discovery.start"
    blocked
    sha256sum -c /opt/dropin /opt/saved
    test ! -e "$found/current"
    test ! -e "$found/gen-1234567890abcdef"
    echo 'PASS legacy drop-in, no release'
    ;;
legacy-restart)
    blocked
    sha256sum -c /opt/dropin
    if systemctl start "$main-discover.service"; then exit 1; fi
    refuse
    blocked
    test "$(systemctl show "$main.service" -p ExecMainStartTimestampMonotonic --value)" = 0
    test "$(systemctl show "$main-discover.service" -p ExecMainStartTimestampMonotonic --value)" = 0
    sha256sum -c /opt/dropin /opt/saved
    unlink "$units/$main-discover.service.d/local.conf"
    # An unrelated failed A must also keep the gate shut.
    cp "$main-discover.service" /opt/intact
    sed -i 's/^ProtectHome=read-only$/ProtectHome=yes/' "$main-discover.service"
    sign
    refuse
    grep -q 'Startprüfung A fehlgeschlagen' /run/result
    blocked
    echo 'PASS restart, retained gate, no discovery or sender, independent A failure'
    cp /opt/intact "$main-discover.service"
    sign
    run
    test ! -e "$gate"
    grep -q ' ok$' "$etc/discovery.start"
    systemctl is-enabled "$main.timer"
    sha256sum -c /opt/saved
    test ! -e "$found/gen-1234567890abcdef"
    echo 'PASS legacy'
    test ! -e /opt/lint-failure
    ;;
esac
