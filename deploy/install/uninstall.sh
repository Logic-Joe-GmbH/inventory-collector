#!/bin/sh
# Entfernt den Inventory Collector von diesem Server, mit allem, was install.sh angelegt hat:
# Timer, Dienst, Suche nach Anwendungen, Programm, Konfiguration samt Kennung, Zustand,
# Protokoll, Benutzer.
# Danach in der Plattform am Host „Erfassung beenden“ wählen; das sperrt die Kennung.
#
#   sudo sh uninstall.sh [--yes]
#
# Nicht angefasst wird, was der Administrator selbst eingerichtet hat (Timer der Containerliste,
# lesender SSH-Lauf); dafür siehe README.md des Collectors, Abschnitt „Entfernen“.
set -eu

fail() { printf 'Abbruch: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "bitte als root ausführen (sudo)"
case "${1-}" in
  --yes) ;;
  "")
    (true < /dev/tty) 2>/dev/null || fail "ohne Eingabe nur mit --yes"
    printf 'Collector mit Konfiguration, Kennung und Protokoll entfernen? [j/N] ' > /dev/tty
    IFS= read -r answer < /dev/tty || answer=''
    case "$answer" in j | J | ja | Ja | y | Y | yes) ;; *) echo "Nichts entfernt."; exit 0 ;; esac
    ;;
  *) fail "unbekannte Angabe: $1" ;;
esac

systemctl disable --now inventory-collector.timer 2>/dev/null || true
systemctl stop inventory-collector.service 2>/dev/null || true
systemctl stop inventory-collector-discover.service 2>/dev/null || true
rm -f /etc/systemd/system/inventory-collector.service /etc/systemd/system/inventory-collector.timer \
  /etc/systemd/system/inventory-collector-discover.service
rm -rf /etc/systemd/system/inventory-collector.service.d
rm -f /var/lib/systemd/timers/stamp-inventory-collector.timer
systemctl daemon-reload
systemctl reset-failed inventory-collector.service inventory-collector-discover.service 2>/dev/null || true
rm -f /usr/local/bin/inventory-collector
rm -rf /usr/local/share/doc/inventory-collector
rm -rf /etc/inventory-collector /var/lib/inventory-collector /var/log/inventory-collector \
  /var/lib/inventory-collector-discovery
if getent passwd inventory-collector >/dev/null; then userdel inventory-collector; fi
if getent group inventory-collector >/dev/null; then groupdel inventory-collector; fi
rm -f /etc/sysusers.d/inventory-collector.conf
echo "Collector entfernt. Jetzt in der Plattform am Host „Erfassung beenden“ wählen (sperrt die Kennung)."
