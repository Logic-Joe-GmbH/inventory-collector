#!/bin/sh
# Runs only in the isolated systemd machine made by run.sh.
set -eu
test -e /.dockerenv
cd /opt/changes
test -f record
base=inventory-collector-changed
path=$base.path
timer=$base.timer
service=inventory-collector.service
units=/etc/systemd/system
delay=6
trap 'rc=$?; if [ "$rc" != 0 ]; then
    echo "FAILED $1"
    systemctl --no-pager status "$path" "$timer" "$service" || :
    cat runs
fi' EXIT

count() { wc -l <runs; }
state() { systemctl show "$1" -p ActiveState --value; }
ready() {
    for i in $(seq 1 90); do
        case "$(systemctl is-system-running 2>/dev/null || :)" in
            running|degraded) return 0 ;;
        esac
        sleep 1
    done
    return 1
}
await_count() {
    for i in $(seq 1 30); do
        if [ "$(count)" = "$1" ]; then return 0; fi
        sleep 1
    done
    return 1
}
# Wait beyond a second complete delay. A pending timer is also a failure.
quiet() {
    sleep $((delay + 2))
    test "$(count)" = "$1"
    test "$(state "$timer")" = inactive
    test "$(state "$path")" = active
}
once() {
    expected=$(($(count) + 1))
    start=$(date +%s)
    "$@"
    await_count "$expected"
    elapsed=$(($(tail -1 runs) - start))
    test "$elapsed" -ge $((delay - 1))
    quiet "$expected"
    echo "PASS $1 starts=1 elapsed=${elapsed}s total=$expected"
}
# Opening an existing file for append changes no package data.
change() { : >>/var/lib/dpkg/status; }
drop_in() {
    mkdir -p "$units/$timer.d"
    printf '%s\n' '[Timer]' 'OnActiveSec=' "OnActiveSec=${delay}s" \
        'RandomizedDelaySec=0' 'AccuracySec=100ms' >"$units/$timer.d/short.conf"
    systemctl daemon-reload
}

case "$1" in
    setup)
        ready
        systemctl --version | head -1
        if [ "$2" != fedora ]; then
            test "$(systemctl --version | awk 'NR==1 {print $2}')" = "$2"
        fi
        systemd-analyze verify "$units/$path" "$units/$timer" >verify.log 2>&1 || { cat verify.log; exit 1; }
        if [ -s verify.log ]; then cat verify.log; exit 1; fi
        echo "PASS verify warnings=0"
        drop_in
        systemctl enable --now "$path"
        quiet 0
        echo "PASS activation starts=0" ;;
    apt)
        export DEBIAN_FRONTEND=noninteractive
        once apt-get -y -qq install ./hello*.deb
        dpkg-query -W hello
        once apt-get -y -qq remove hello
        test ! -x /usr/bin/hello
        n=$(count)
        dpkg-query -W >/dev/null
        quiet "$n"
        echo "PASS dpkg-query starts=0" ;;
    timing)
        # Repeated changes leave the original deadline in place.
        n=$(count)
        change
        sleep 2
        test "$(state "$timer")" = active
        due=$(systemctl show "$timer" -p NextElapseUSecMonotonic --value)
        test -n "$due"
        for i in 1 2 3 4 5; do change; done
        test "$(systemctl show "$timer" -p NextElapseUSecMonotonic --value)" = "$due"
        await_count $((n + 1))
        quiet $((n + 1))
        echo "PASS burst changes=6 starts=1 deadline=unchanged"

        echo 10 >duration
        n=$(count)
        change
        await_count $((n + 1))
        change
        sleep 11
        quiet $((n + 1))
        echo "PASS change-during-run followups=0"
        n=$(count)
        systemctl start --no-block "$service"
        await_count $((n + 1))
        change
        sleep 11
        quiet $((n + 1))
        echo "PASS daily-overlap additional=0"

        echo 0 >duration
        echo 1 >result
        once change
        test "$(state "$service")" = failed
        echo 0 >result
        once change
        test "$(state "$service")" = inactive
        echo "PASS failure and next change" ;;
    before-restart)
        count >before
        change
        sleep 1
        test "$(state "$timer")" = active ;;
    after-restart)
        ready
        quiet "$(cat before)"
        echo "PASS restart replay=0"
        once change ;;
    no-remain)
        systemctl stop "$path" "$timer"
        sed -i '/^RemainAfterElapse=/d' "$units/$timer"
        systemctl daemon-reload
        systemctl start "$path"
        n=$(count)
        change
        await_count $((n + 1))
        sleep 2
        test "$(state "$timer")" = active
        change
        sleep $((delay + 2))
        test "$(count)" = $((n + 1))
        echo "MUTATION no-remain second-change=missed timer=active" ;;
    apk)
        once /opt/payload/apk.static --no-network --keys-dir /opt/payload/keys \
            --initdb --no-scripts add /opt/payload/alpine-keys-*.apk
        test -s /lib/apk/db/installed
        n=$(count)
        /opt/payload/apk.static --no-network info >/dev/null
        quiet "$n"
        echo "PASS apk-info starts=0" ;;
    rpm)
        rpm --version
        once dnf -y --disablerepo='*' install ./tree-*.rpm
        test -x /usr/bin/tree
        n=$(count)
        rpm -qa >installed
        test -s installed
        quiet "$n"
        echo "PASS rpm-qa starts=0" ;;
    wal)
        systemctl stop "$path" "$timer"
        mkdir -p "$units/$path.d"
        printf '%s\n' '[Path]' 'PathChanged=/var/lib/rpm/rpmdb.sqlite-wal' \
            'PathChanged=/usr/lib/sysimage/rpm/rpmdb.sqlite-wal' >"$units/$path.d/wal.conf"
        systemctl daemon-reload
        systemctl start "$path"
        quiet "$(count)"
        query() { rpm -qa >/dev/null; }
        once query
        echo "MUTATION wal rpm-qa starts=1" ;;
    *) exit 2 ;;
esac
