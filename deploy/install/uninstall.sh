#!/bin/sh
# Gemeinsame Prüfungen auch für die signierte Einrichtung.
set -efu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
umask 077
ETC=/etc/inventory-collector
REC=$ETC/.installation
LIB=/usr/local/lib/inventory-collector
DOC=/usr/local/share/doc/inventory-collector
BIN=/usr/local/bin/inventory-collector
LIST=/usr/local/bin/inventory-container-list
UNITS=/etc/systemd/system
STATE=/var/lib/inventory-collector
LOG=/var/log/inventory-collector
DATA=/var/lib/inventory-collector-containers
CHECK=inventory-collector-discover-check.sh
SYS=/etc/sysusers.d/inventory-collector.conf
DROP=$UNITS/inventory-collector.service.d
GATE=$ETC/discovery-migration.pending
MAIN=inventory-collector
DISC=inventory-discovery
DOCKER=inventory-collector-containers
READ=inventory-discovery-read
DREAD=inventory-container-read
HOST_UNITS="$MAIN.service $MAIN.timer $MAIN-discover.service $MAIN-discover-check.service $MAIN-changed.path $MAIN-changed.timer"
LIST_UNITS="$DOCKER.service $DOCKER.timer"

fail() { printf 'Abbruch: %s\n' "$*" >&2; exit 1; }
exists() { [ -e "$1" ] || [ -L "$1" ]; }
trusted() {
    [ ! -L "$1" ] && [ -d "$1" ] || return 1
    case "$(stat -c '%u:%a' "$1")" in 0:[0-7][0145][0145]) return 0 ;; *) return 1 ;; esac
}
regular() {
    [ ! -L "$1" ] && [ -f "$1" ] || return 1
    case "$(stat -c '%u:%h:%a' "$1")" in "$2":1:[0-7][0145][0145]) return 0 ;; *) return 1 ;; esac
}
safe_parents() {
    for parent in / /etc /etc/systemd "$UNITS" /usr /usr/local /var /var/lib /var/log /run; do
        trusted "$parent" || fail "unsicherer Pfad $parent"
    done
    for parent in /usr/local/bin /usr/local/lib /usr/local/share /usr/local/share/doc /etc/sysusers.d "$ETC" "$LIB" "$DOC" "$DROP" "$REC" "$UNITS/timers.target.wants" "$UNITS/multi-user.target.wants" /var/lib/systemd /var/lib/systemd/timers; do
        if exists "$parent"; then trusted "$parent" || fail "unsicherer Pfad $parent"; fi
    done
}
lock() {
    safe_parents
    exec 9</etc
    flock -n 9 || fail "Einrichtung läuft bereits"
    safe_parents
}
digest() {
    checksum=$(sha256sum < "$1") || return 1
    printf '%s\n' "${checksum%% *}"
}
recorded() {
    regular "$REC/$1" 0 && [ "$(cat "$REC/$1")" = "$2" ]
}
owned() {
    regular "$1" 0 || return 1
    hash=$(digest "$1") || return 1
    recorded "${1##*/}.sha" "$hash" || recorded "${1##*/}.pending" "$hash"
}
user_ok() {
    account=$(getent passwd "$1") || return 1
    group=$(getent group "$2") || return 1
    group_id=$(printf '%s\n' "$group" | cut -d: -f3)
    user_id=$(printf '%s\n' "$account" | cut -d: -f3)
    [ "$user_id" -gt 0 ] && [ "$group_id" -gt 0 ] &&
        [ "$account" = "$1:x:$user_id:$group_id:$3:/nonexistent:/usr/sbin/nologin" ] &&
        [ "$group" = "$2:x:$group_id:" ] &&
        grep -Fxq "$account" /etc/passwd && grep -Fxq "$group" /etc/group &&
        [ "$(id -G "$1")" = "$group_id" ] &&
        getent shadow "$1" | grep -Eq "^$1:(!|[*])"
}
identical() {
    user_ok "$1" "$2" "$3" && recorded "$1.uid" "$user_id" && recorded "$2.gid" "$group_id"
}
own_unit() {
    if exists "$UNITS/$1"; then owned "$UNITS/$1" || return 1; fi
    unit_links "$1"
}
unit_links() {
    for folder in timers.target.wants multi-user.target.wants; do
        link=$UNITS/$folder/$1
        if exists "$link"; then
            [ -L "$link" ] && [ "$(readlink "$link")" = "$UNITS/$1" ] && exists "$UNITS/$1" || return 1
        fi
    done
    if ! exists "$UNITS/$1"; then
        path=$(systemctl show -p FragmentPath --value "$1" 2>/dev/null) || return 1
        [ -z "$path" ] || return 1
    fi
}
stop_trigger() {
    if exists "$UNITS/$1"; then systemctl disable --now "$1" || fail "Auslöser $1 läuft noch"; fi
}
quiet_service() {
    if exists "$UNITS/$1"; then
        busy=0
        while :; do
            status=$(systemctl show --value -p ActiveState "$1") || fail "Status $1 unbekannt"
            case "$status" in inactive|failed) break ;; esac
            busy=$((busy+1))
            [ "$busy" -le 1200 ] || fail "Dienst $1 läuft noch"
            sleep 1
        done
    fi
}
quiesce() {
    stop_trigger "$MAIN.timer"
    stop_trigger "$MAIN-changed.path"
    if exists "$UNITS/$MAIN-changed.timer"; then systemctl stop "$MAIN-changed.timer"; fi
    if [ "$list_owned" = yes ]; then stop_trigger "$DOCKER.timer"; quiet_service "$DOCKER.service"; fi
    quiet_service "$MAIN.service"
    quiet_service "$MAIN-discover.service"
    quiet_service "$MAIN-discover-check.service"
}
forget() {
    if exists "$1"; then
        owned "$1" || fail "fremde Datei $1"
        unlink "$1"
    fi
    for suffix in sha pending; do
        proof=$REC/${1##*/}.$suffix
        if exists "$proof"; then regular "$proof" 0 || fail "fremder Vermerk"; unlink "$proof"; fi
    done
}
clear_file() {
    if exists "$1"; then
        regular "$1" "$2" || fail "fremde Datei $1"
        unlink "$1"
    fi
}
remove_dir() {
    if exists "$1"; then rmdir "$1" || fail "fremde Einträge in $1"; fi
}
mark() {
    if exists "$REC/$1"; then regular "$REC/$1" 0 || fail "fremder Vermerk"; fi
    temp=$(mktemp "$REC/.write.XXXXXXXX")
    printf '%s\n' "$2" > "$temp"
    sync "$temp"
    mv -fT "$temp" "$REC/$1"
    sync "$REC"
}
# Only the last component may disappear between a synced checkpoint and
# the next inspection. Pin surviving objects, including their birth time
# where available. Always check parents before looking at their children.
source_shape() {
    shape=none
    leaf=
    for part in "$LIB/$1" "$LIB/$1/systemd" "$LIB/$1/systemd/incoming"; do
        if ! exists "$part"; then return 0; fi
        trusted "$part" || fail "unsichere Quelle"
        [ "$(stat -c '%u:%g:%a' "$part")" = 0:0:755 ] || fail "unsichere Quelle"
        stamp=$(TZ=UTC stat -c '%d:%i:%w' "$part") || fail "Quelle nicht lesbar"
        shape="$shape|$stamp"
        leaf=$part
        children=$(find "$part" -mindepth 1 -maxdepth 1 -printf '%f/') || fail "Quelle nicht lesbar"
        case "$part:$children" in
            "$part:") break ;;
            "$LIB/$1:systemd/"|"$LIB/$1/systemd:incoming/") ;;
            "$LIB/empty-containers-run:docker.sock/systemd/"|"$LIB/empty-containers-run:systemd/docker.sock/") ;;
            *) fail "fremde Einträge in der Quelle" ;;
        esac
    done
    if [ "$1" = empty-containers-run ] && exists "$LIB/$1/docker.sock"; then
        [ "$leaf" = "$LIB/$1/systemd/incoming" ] || fail "unvollständige Quelle"
        leaf=$LIB/$1/docker.sock
        regular "$leaf" 0 || fail "fremder Einhängepunkt"
        [ "$(stat -c '%u:%g:%a:%s' "$leaf")" = 0:0:644:0 ] || fail "fremder Einhängepunkt"
        stamp=$(TZ=UTC stat -c '%d:%i:%w' "$leaf") || fail "Quelle nicht lesbar"
        shape="$shape|$stamp"
    fi
}
check_source() {
    recorded "$1" managed || fail "fremde Quelle"
    source_shape "$1"
    if exists "$REC/$1.removing"; then
        regular "$REC/$1.removing" 0 || fail "fremder Vermerk"
        before=$(cat "$REC/$1.removing")
        [ "$shape" = "$before" ] || [ "$shape" = "${before%|*}" ] || fail "geänderte Quelle"
    else
        case "$1:$leaf" in
            "empty-run:$LIB/empty-run/systemd/incoming"|"empty-containers-run:$LIB/empty-containers-run/docker.sock") ;;
            *) fail "unvollständige Quelle" ;;
        esac
        if exists "$REC/$1.identity"; then recorded "$1.identity" "$shape" || fail "geänderte Quelle"; fi
    fi
}
remove_source() {
    if ! exists "$REC/$1"; then
        if exists "$LIB/$1"; then fail "fremde Quelle"; fi
        clear_file "$REC/$1.removing" 0
        return 0
    fi
    while :; do
        check_source "$1"
        mark "$1.removing" "$shape"
        if [ -z "$leaf" ]; then break; fi
        if [ "$leaf" = "$LIB/$1/docker.sock" ]; then
            clear_file "$leaf" 0
        else
            remove_dir "$leaf"
        fi
        sync "${leaf%/*}"
    done
    clear_file "$REC/$1.identity" 0
    clear_file "$REC/$1" 0
    sync "$REC"
    clear_file "$REC/$1.removing" 0
}
remove_user() {
    if getent passwd "$1" >/dev/null; then
        identical "$1" "$2" "$3" || fail "fremdes Konto $1"
        userdel "$1"
    fi
    clear_file "$REC/$1.uid" 0
}
remove_group() {
    if getent group "$1" >/dev/null; then
        recorded "$1.gid" "$(getent group "$1" | cut -d: -f3)" || fail "fremde Gruppe $1"
        groupdel "$1"
    fi
    clear_file "$REC/$1.gid" 0
}
# A deleted fragment can remain in the manager's cache until reload.
# Refresh only under our receipt, then run all ownership checks again.
list_status() {
    list_owned=no
    list_phase=ready
    if exists "$REC/list"; then
        recorded list managed || fail "fremder Listenvermerk"
        list_owned=yes
    fi
    if exists "$REC/list-removal"; then
        regular "$REC/list-removal" 0 || fail "fremder Listenvermerk"
        list_phase=$(cat "$REC/list-removal")
        case "$list_phase" in
            units|helper|user)
                [ "$list_owned" = yes ] || fail "Listenvermerk fehlt"
                for item in $LIST_UNITS; do
                    if exists "$UNITS/$item"; then own_unit "$item" || fail "fremde Einheit $item"; fi
                done
                systemctl daemon-reload ;;
            data|source) ;;
            done) list_owned=yes ;;
            *) fail "fremder Listenvermerk" ;;
        esac
        [ "$list_owned" = yes ] || fail "Listenvermerk fehlt"
    fi
}
list_check() {
    for item in $LIST_UNITS; do
        own_unit "$item" || fail "fremde Einheit $item"
        if ! exists "$UNITS/$item"; then
            case "$list_phase" in units|helper|user|done) ;; *) fail "Listeneinheit fehlt" ;; esac
            status=$(systemctl show --value -p ActiveState "$item") || fail "Status $item unbekannt"
            case "$status" in inactive|failed) ;; *) fail "Einheit $item läuft noch" ;; esac
        fi
    done
    if getent passwd "$DOCKER" >/dev/null; then
        identical "$DOCKER" "$DREAD" "Inventory container list" || fail "fremdes Listenkonto"
    else
        case "$list_phase" in user|done) ;; *) fail "Listenkonto fehlt" ;; esac
    fi
    if exists "$LIST"; then
        owned "$LIST" || fail "fremdes Listenprogramm"
    else
        case "$list_phase" in helper|user|done) ;; *) fail "Listenprogramm fehlt" ;; esac
    fi
    case "$list_phase" in
        ready|data) check_source empty-containers-run ;;
        source)
            if exists "$REC/empty-containers-run"; then check_source empty-containers-run
            elif exists "$LIB/empty-containers-run"; then fail "fremde Quelle"; fi ;;
        *) if exists "$LIB/empty-containers-run"; then fail "fremde Quelle"; fi ;;
    esac
    case "$list_phase" in
        ready|data) ;;
        *) if exists "$DATA"; then fail "fremde Liste"; fi ;;
    esac
}
list_step() {
    mark list-removal "$1"
    list_phase=$1
}
remove_list() {
    if [ "$list_owned" != yes ]; then return 0; fi
    list_check
    if [ "$list_phase" = ready ]; then list_step data; fi
    if [ "$list_phase" = data ]; then
        if exists "$DATA"; then
            [ ! -L "$DATA" ] || fail "fremde Liste"
            [ -d "$DATA" ] || fail "fremde Liste"
            [ "$(stat -c %u "$DATA")" = "$(cat "$REC/$DOCKER.uid")" ] || fail "fremde Liste"
            clear_file "$DATA/containers.v2.json" "$(cat "$REC/$DOCKER.uid")"
            remove_dir "$DATA"
        fi
        list_step source
    fi
    if [ "$list_phase" = source ]; then
        remove_source empty-containers-run
        list_step units
    fi
    if [ "$list_phase" = units ]; then
        for unit in $LIST_UNITS; do
            forget "$UNITS/$unit"
        done
        sync "$UNITS"
        systemctl daemon-reload
        list_step helper
    fi
    if [ "$list_phase" = helper ]; then
        forget "$LIST"
        sync /usr/local/bin
        list_step user
    fi
    if [ "$list_phase" = user ]; then
        remove_user "$DOCKER" "$DREAD" "Inventory container list"
        list_step 'done'
    fi
    clear_file "$REC/list" 0
    sync "$REC"
    clear_file "$REC/list-removal" 0
    list_owned=no
    list_phase=ready
}
case "${1-}" in --library) return 0 ;; esac

[ "$(id -u)" = 0 ] || fail "bitte als root ausführen (sudo)"
case "${1-}" in
    --yes) ;;
    "")
        (true < /dev/tty) 2>/dev/null || fail "ohne Eingabe nur mit --yes"
        printf 'Collector mit Kennung und Protokoll entfernen? [j/N] ' > /dev/tty
        IFS= read -r answer < /dev/tty || answer=''
        case "$answer" in j|J|ja|Ja|y|Y|yes) ;; *) exit 0 ;; esac ;;
    *) fail "unbekannte Angabe" ;;
esac
lock
if ! exists "$REC"; then
    if exists "$ETC" || exists "$BIN"; then fail "Installationsvermerk fehlt"; fi
    exit 0
fi
[ "$(stat -c '%u:%g:%a' "$REC")" = 0:0:700 ] || fail "unsicherer Installationsvermerk"
recorded format 1 || fail "kein eigener Installationsvermerk"
# Checkpoint the last completed group. Do not execute a partially
# removed program on a retry after the output directory was removed.
phase() { mark removing "$1"; }
if ! exists "$REC/removing" || recorded removing output || recorded removing list || recorded removing source; then
    for unit in $HOST_UNITS; do own_unit "$unit" || fail "fremde Einheit $unit"; done
    list_status
    if [ "$list_owned" = yes ]; then list_check; fi
    identical "$MAIN" "$MAIN" "Inventory collector" || fail "fremdes Versandkonto"
    sender=$user_id
    identical "$DISC" "$READ" "Inventory discovery" || fail "fremdes Suchkonto"
    uid=$user_id gid=$group_id
    owned "$BIN" || fail "fremdes Programm"
    owned "$LIB/$CHECK" || fail "fremdes Prüfskript"
    for dir in "$STATE" "$LOG"; do
        if exists "$dir"; then
            [ ! -L "$dir" ] || fail "fremdes Verzeichnis $dir"
            [ -d "$dir" ] || fail "fremdes Verzeichnis $dir"
            [ "$(stat -c %u "$dir")" = "$sender" ] || fail "fremdes Verzeichnis $dir"
        fi
    done
    for object in "$DROP/network.conf" "$SYS" "$DOC/NOTICE" "$DOC/LICENSE" "$ETC/hosts" "$ETC/discovery.uid"; do
        if exists "$object"; then owned "$object" || fail "fremde Datei $object"; fi
    done
    quiesce
    if ! recorded removing source || exists "$REC/empty-run"; then check_source empty-run; fi
    if exists "$GATE"; then
        regular "$GATE" 0 || fail "fremde Marke"
    else
        (umask 022; set -C; : > "$GATE")
    fi
    sync "$GATE" "$ETC"
    if ! exists "$REC/removing"; then phase output; fi
    if recorded removing output; then
        "$BIN" setup remove "$uid" "$gid" || fail "fremde Einträge in der Ausgabe"
        phase list
    fi
    if recorded removing list; then
        # A reboot must not recreate a removed account via sysusers.
        forget "$SYS"
        sync /etc/sysusers.d
        remove_list
        phase source
    fi
    remove_source empty-run
    phase files
fi
if recorded removing files; then
    systemctl daemon-reload
    for unit in $HOST_UNITS; do own_unit "$unit" || fail "fremde Einheit $unit"; done
    list_owned=no
    quiesce
    sender=$(cat "$REC/$MAIN.uid")
    identical "$MAIN" "$MAIN" "Inventory collector" || fail "fremdes Versandkonto"
    for dir in "$STATE" "$LOG"; do
        if exists "$dir"; then
            [ ! -L "$dir" ] || fail "fremdes Verzeichnis $dir"
            [ "$(stat -c %u "$dir")" = "$sender" ] || fail "fremdes Verzeichnis $dir"
        fi
    done
    for unit in $HOST_UNITS; do forget "$UNITS/$unit"; done
    forget "$DROP/network.conf"
    forget "$SYS"
    forget "$LIB/$CHECK"
    forget "$DOC/NOTICE"
    forget "$DOC/LICENSE"
    forget "$ETC/hosts"
    forget "$ETC/discovery.uid"
    forget "$BIN"
    systemctl daemon-reload
    clear_file /var/lib/systemd/timers/stamp-inventory-collector.timer 0
    for file in state.json state.json.lock discovery.used; do clear_file "$STATE/$file" "$sender"; done
    clear_file "$LOG/collector.log" "$sender"
    clear_file "$ETC/token" "$sender"
    for file in config.json preview.json discovery.start discovery-migration.pending; do clear_file "$ETC/$file" 0; done
    phase accounts
fi
recorded removing accounts || fail "fremder Vermerk"
remove_user "$DISC" "$READ" "Inventory discovery"
remove_user "$MAIN" "$MAIN" "Inventory collector"
for group_name in "$READ" "$DREAD" "$MAIN"; do remove_group "$group_name"; done
for file in version salt.digest enabled removing format; do clear_file "$REC/$file" 0; done
remove_dir "$REC"
for dir in "$ETC" "$LIB" "$DROP" "$STATE" "$LOG" "$DOC"; do
    if exists "$dir" && ! rmdir "$dir" 2>/dev/null; then printf 'Fremder Inhalt bleibt in %s\n' "$dir" >&2; fi
done
echo "Collector entfernt. Jetzt in der Plattform am Host Erfassung beenden wählen."
