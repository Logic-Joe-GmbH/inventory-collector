#!/bin/sh
# Use a disposable test host. Install packages in temporary,
# unprivileged staging containers. The systemd machines have no network,
# host mounts or Docker socket. Track only IDs created by this invocation.
set -eu
CDPATH= cd -P "$(dirname "$0")/../../../.."
tests=internal/app/testdata/changed
units=deploy/systemd
stage= machine= built= apk= pulled=

cleanup() {
    code=$?
    set +e
    for id in "$machine" "$stage" "$apk"; do
        if [ -n "$id" ]; then docker container rm -f "$id" >/dev/null || code=1; fi
    done
    if [ -n "$built" ]; then docker image rm "$built" >/dev/null || code=1; fi
    for ref in $pulled; do docker image rm "$ref" >/dev/null || code=1; done
    exit "$code"
}

base() {
    for ref in "$@"; do
        if docker image inspect "$ref" >/dev/null 2>&1; then
            image=$ref
            return
        fi
    done
    # The first argument is always a minimal distribution image.
    docker pull -q "$1" >/dev/null || return 1
    pulled="$pulled $1"
    image=$1
}

run_case() (
    set -eu
    trap cleanup EXIT
    echo "CASE $1"
    case "$1" in
        249) base ubuntu:22.04 ubuntu:jammy ;;
        255) base ubuntu:24.04 ubuntu:noble ;;
        fedora)
            if ! base quay.io/fedora/fedora-minimal:45 fedora:45 fedora:latest; then
                base registry.fedoraproject.org/fedora-minimal:45
            fi ;;
    esac
    echo "base=$image"
    stage=$(docker create --entrypoint /bin/sh "$image" /prepare.sh "$1")
    docker cp "$tests/prepare.sh" "$stage:/prepare.sh"
    docker start -a "$stage"
    test "$(docker inspect -f '{{.State.ExitCode}}' "$stage")" = 0
    built=$(docker commit "$stage")
    docker container rm "$stage" >/dev/null
    stage=
    machine=$(docker create --privileged --network none --cgroupns=private \
        --tmpfs /run:mode=755 --tmpfs /run/lock --stop-signal SIGRTMIN+3 \
        --env container=docker --entrypoint /sbin/init "$built" --system)
    for ext in path timer; do
        docker cp "$units/inventory-collector-changed.$ext" "$machine:/etc/systemd/system/"
    done
    docker cp "$tests/inside.sh" "$machine:/inside.sh"
    docker start "$machine" >/dev/null
    inside() { docker exec "$machine" sh /inside.sh "$@"; }
    inside setup "$1"
    result=0
    case "$1" in
        249)
            inside apt || result=1
            inside timing || result=1
            inside before-restart
            docker restart -t 3 "$machine" >/dev/null
            inside after-restart || result=1
            inside no-remain ;;
        255)
            base alpine:3.25
            apk=$(docker create --entrypoint /bin/sh "$image" -ec '
                apk add --no-cache apk-tools-static
                mkdir /payload
                cp -r /etc/apk/keys /sbin/apk.static /payload/
                apk fetch --no-cache -o /payload alpine-keys')
            docker start -a "$apk"
            test "$(docker inspect -f '{{.State.ExitCode}}' "$apk")" = 0
            docker cp "$apk:/payload" - | docker cp - "$machine:/opt/"
            inside apk ;;
        fedora)
            inside rpm || result=1
            inside wal ;;
    esac
    test "$result" = 0
    echo "PASS $1"
)

rc=0
for platform in 249 255 fedora; do
    set +e
    run_case "$platform"
    status=$?
    set -e
    echo "RESULT $platform exit=$status"
    if [ "$status" != 0 ]; then rc=1; fi
done
exit "$rc"
