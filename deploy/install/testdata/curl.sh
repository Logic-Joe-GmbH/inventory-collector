#!/bin/sh
set -eu
test -e /.dockerenv
if [ "$1" != -q ]; then exec /opt/real-curl "$@"; fi
while [ "$#" -gt 0 ]; do
    case "$1" in
      --output) dest=$2; shift ;;
      https://localhost*/collector/0.6.0/*) cp "/opt/delivery/${1##*/}" "$dest"; exit ;;
      https://localhost/v1/enrollments)
        if [ -f /run/enroll.sha256 ]; then
            mkdir /run/enrolled
            sha256sum --status -c /run/enroll.sha256
        else
            cat >/dev/null
        fi
        cat /opt/token
        exit ;;
    esac
    shift
done
exit 1
