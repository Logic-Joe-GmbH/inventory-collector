#!/bin/sh
# Invoked by systemd and by the installer after staging a complete unit.
# No data from the bus, account database or journal is copied to the marker.
set -efu
PATH=/usr/bin:/bin
export PATH LC_ALL=C
umask 022
unit=inventory-collector-discover.service
admin=/etc/inventory-collector
marker=$admin/discovery.start

fail() {
    printf '%s\n' discovery_check_failed >&2
    exit 1
}

# Every lookup below a directory is relative to its open descriptor.
# A root-owned, non-writable parent is checked before opening its child.
directory() {
    [ ! -L "$1" ] && [ -d "$1" ] || fail
    before=$(stat -c '%d:%i' "$1") || fail
    exec 4<"$1"
    [ "$(stat -Lc '%d:%i' /proc/self/fd/4)" = "$before" ] || fail
    st=$(stat -Lc '%u:%g:%a' /proc/self/fd/4) || fail
    case "$2" in
        parent) case "$st" in 0:*:[0-7][0145][0145]) ;; *) fail ;; esac ;;
        *) [ "$st" = 0:0:755 ] || fail ;;
    esac
    exec 3<&4
    if [ "$2" != parent ]; then
        entries=$(find -H /proc/self/fd/3 -mindepth 1 -maxdepth 1 -printf '%f/') || fail
        case "$2:$entries" in
            containers:docker.sock/systemd/|containers:systemd/docker.sock/) ;;
            containers:*) fail ;;
            *) [ "$entries" = "$2" ] || fail ;;
        esac
    fi
}

check_container_source() {
    directory /proc/self/fd/3/empty-containers-run containers
    p=/proc/self/fd/3/docker.sock
    [ ! -L "$p" ] && [ -f "$p" ] || fail
    before=$(stat -c '%d:%i' "$p") || fail
    exec 5<"$p"
    [ "$(stat -Lc '%d:%i' /proc/self/fd/5)" = "$before" ] || fail
    [ "$(stat -Lc '%u:%g:%a:%s:%h:%F' /proc/self/fd/5)" = '0:0:644:0:1:regular empty file' ] || fail
    directory /proc/self/fd/3/systemd incoming/
    directory /proc/self/fd/3/incoming ''
}

check_source() {
    directory / parent
    for part in usr local lib inventory-collector; do
        directory "/proc/self/fd/3/$part" parent
    done
    if [ "${1-}" = containers ]; then check_container_source; return; fi
    if [ -e /proc/self/fd/3/empty-containers-run ] || [ -L /proc/self/fd/3/empty-containers-run ] ||
       [ -f /etc/systemd/system/inventory-collector-containers.service ]; then
        (check_container_source) || fail
    fi
    directory /proc/self/fd/3/empty-run systemd/
    directory /proc/self/fd/3/systemd incoming/
    directory /proc/self/fd/3/incoming ''
}

check_unit() {
    props=User,AmbientCapabilities,CapabilityBoundingSet,ProcSubset,RestrictAddressFamilies,SystemCallFilter,MountFlags,PrivateMounts,ReadWritePaths,TemporaryFileSystem,BindReadOnlyPaths,InaccessiblePaths,PrivateTmp,PrivateIPC,PrivateDevices,PrivateNetwork,ProtectSystem,ProtectHome,NoNewPrivileges,RemoveIPC,DropInPaths,TasksMax
    show=$(systemctl show --all --property="$props" "$unit") || fail
    printf '%s\n' "$show" | awk -v props="$props" '
    BEGIN {
        count=split(props, names, ",")
        for(i=1;i<=count;i++) expected[names[i]]="yes"
        expected["User"]="inventory-discovery"
        expected["TasksMax"]="64"
        expected["AmbientCapabilities"]=expected["CapabilityBoundingSet"]="cap_dac_read_search"
        expected["ProcSubset"]="pid"
        expected["RestrictAddressFamilies"]=expected["DropInPaths"]=""
        expected["MountFlags"]="private"
        expected["ReadWritePaths"]="/var/lib/inventory-collector-discovery"
        expected["TemporaryFileSystem"]="/tmp:ro /var/tmp:ro"
        expected["BindReadOnlyPaths"]="/usr/local/lib/inventory-collector/empty-run:/run:rbind"
        expected["InaccessiblePaths"]="-/dev/shm -/dev/mqueue"
        expected["PrivateTmp"]="no"
        expected["ProtectSystem"]="strict"
        expected["ProtectHome"]="read-only"
    }
    {
        sep=index($0,"=")
        k=substr($0,1,sep-1)
        v=substr($0,sep+1)
        if (!sep || !(k in expected) || seen[k]++) exit 1
        if(k=="SystemCallFilter") {
            if(v !~ /^[A-Za-z0-9_]+( [A-Za-z0-9_]+)*$/) exit 1
            n=split(v,call," ")
            for(i=1;i<=n;i++) if(call[i] ~ /^(connect|ptrace|pidfd_getfd|process_vm_readv|process_vm_writev|process_madvise|kcmp|mount|umount2|pivot_root)$/) exit 1
        } else if(k=="TemporaryFileSystem" && v=="/var/tmp:ro /tmp:ro") next
        else if(k=="InaccessiblePaths" && v=="-/dev/mqueue -/dev/shm") next
        else if(v!=expected[k]) exit 1
    }
    END {for(k in expected) if(seen[k]!=1) exit 1}' || fail
    families=$(busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/inventory_2dcollector_2ddiscover_2eservice org.freedesktop.systemd1.Service RestrictAddressFamilies) || fail
    [ "$families" = '(bas) true 0' ] || fail
}

check_manager() {
    version=$(systemctl show --property=Version --value) || fail
    # The manager reports 249.11-0ubuntu3.23 or 252-79.el9_9.1.alma.1,
    # for example. Match the complete value before comparing the major.
    printf '%s\n' "$version" | awk '
        /^[1-9][0-9][0-9]([.][0-9]+)*(-[0-9][A-Za-z0-9+~_]*([.-][A-Za-z0-9+~_]+)*)?$/ { ok = ($0 + 0 >= 249) }
        END { exit !(NR == 1 && ok) }
    ' || fail
}

check_reload() {
    last=$(journalctl -b --no-pager -n 1 --show-cursor) || fail
    cursor=$(printf '%s\n' "$last" | tail -n 1) || fail
    case "$cursor" in '-- cursor: '?*) cursor=${cursor#-- cursor: } ;; *) fail ;; esac
    systemctl daemon-reload || fail
    journalctl --sync || fail
    lines=$(journalctl -b --no-pager --after-cursor="$cursor" _PID=1 -o cat) || fail
    printf '%s\n' "$lines" | awk -v unit="$unit" 'index($0,unit) && /Unknown|ignoring|Invalid|Failed to parse/ {exit 1}' || fail
}

write_marker() {
    file=$(mktemp "$admin/.start.XXXXXXXX") || fail
    printf '%s %s\n' "$id" "$1" >"$file" && chmod 0644 "$file" && mv -fT "$file" "$marker" || fail
}

# Installer uses this read-only mode before creating any files.
if [ "${1-}" = --version-only ]; then check_manager; exit 0; fi
if [ "${1-}" = --check-containers-source ]; then check_source containers; exit 0; fi
[ "$#" = 0 ] || fail
id=$(tr -d '-' </proc/sys/kernel/random/uuid) || fail
case "$id" in *[!0-9a-f]*) fail ;; esac
[ "${#id}" = 32 ] || fail
write_marker discovery_check_failed
check_manager
check_source
check_reload
check_unit
write_marker ok
