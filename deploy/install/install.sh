#!/bin/sh
# Installiert oder aktualisiert den Inventory Collector auf diesem Server: Debian, Ubuntu und
# davon abgeleitete Systeme mit systemd und dpkg. Den fertigen Befehl zeigt die Plattform am
# Host unter „Erfassung einrichten“; dieselben Schritte einzeln zeigt sie dort unter „Schritt
# für Schritt“.
#
#   printf '%s\n' CODE | sudo sh install.sh --platform URL --sums-sha256 HASH \
#     --allowed-signers allowed_signers --host ID --code-stdin
#   printf '%s\n' SCHLÜSSEL | sudo sh install.sh --platform URL --sums-sha256 HASH \
#     --allowed-signers allowed_signers --key-stdin [--host-label NAME] [--yes]
#   sudo sh install.sh --platform URL --sums-sha256 HASH --allowed-signers allowed_signers [--yes]
#                                                                        (Aktualisieren)
#
#   --platform URL      Adresse des Ingest-Dienstes; nur von dort wird geladen und gesendet
#   --sums-sha256 HASH  erwartete SHA-256 der Datei SHA256SUMS (aus der Plattform)
#   --allowed-signers DATEI
#                       Zeile des Veröffentlichungsschlüssels (aus dem Befehl): Die Signatur
#                       von SHA256SUMS wird damit geprüft (ssh-keygen -Y verify), bevor etwas
#                       installiert wird. Ohne die Angabe: keine Signatur, nur die Prüfsummen
#                       (Veröffentlichungen, die noch nicht signiert sind)
#   --host ID           Host in der Plattform, für den der Einmal-Code gilt
#   --code-stdin        Einmal-Code der Plattform von der Standardeingabe lesen; das Skript
#                       tauscht ihn gegen die Kennung des Hosts. Ohne Code bleibt die vorhandene.
#   --key-stdin         Einrichtungsschlüssel eines Systems von der Standardeingabe lesen (für
#                       viele Server, ohne --host): Der Server wird ein neuer Host des Systems,
#                       benannt nach --host-label oder seinem Hostnamen. Hat der Server schon
#                       eine Kennung, bleibt sie, und der Schlüssel wird nicht eingelöst.
#   --key-file DATEI    wie --key-stdin, der Schlüssel aus einer Datei (Ansible, cloud-init)
#   --token-file DATEI  statt des Codes: Kennung aus einer Datei
#   --host-label NAME   Bezeichnung des Hosts (nur bei der ersten Einrichtung)
#   --allow-downgrade   auch eine ältere Version als die installierte einrichten
#   --yes               ohne Rückfrage senden und den täglichen Lauf einschalten
#
# Weder Code, Schlüssel noch Kennung stehen auf der Kommandozeile oder in einer Ausgabe.
# Installiert wird nur der Collector. Ein zweiter Aufruf aktualisiert; entfernen mit uninstall.sh.
set -eu
umask 077

VERSION='@VERSION@'
BIN=/usr/local/bin/inventory-collector
ETC=/etc/inventory-collector
FOUND=/var/lib/inventory-collector-discovery
UNITS=/etc/systemd/system
# Wer eine Veröffentlichung signiert, und wofür: Eine Signatur zu einem anderen Zweck gilt hier nicht.
PRINCIPAL=collector-release
NAMESPACE=secmon-collector-release
KEY_LINE='^collector-release namespaces="secmon-collector-release" (ssh-ed25519|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]+={0,2}$'
NL='
'

say() { printf '%s\n' "$*"; }
# Nur nach dem Einlösen eines Codes in diesem Aufruf.
show_check_value() {
  [ -n "${check_value:-}" ] || return 0
  say ""
  say "Prüfwert: $check_value"
  if [ "${via_key:-no}" = yes ]; then
    say "Eingerichtet mit einem Einrichtungsschlüssel: den Prüfwert in der Plattform unter „Warten auf den Prüfwert“ eintragen (Kundenportal: Server). Ohne ihn zählt kein Bestand; nach 24 Stunden verfällt die Einrichtung."
  else
    say "Über einen Einrichtungslink: auf der Seite des Links eintragen; im Kundenportal: im Dialog der Einrichtung."
  fi
}
fail() { printf 'Abbruch: %s\n' "$*" >&2; exit 1; }
tty_ok() { (true < /dev/tty) 2>/dev/null; }
# Ein Wert passt nur als Ganzes, in einer Zeile.
matches() {
  case $1 in *"$NL"*) return 1 ;; esac
  printf '%s' "$1" | grep -Eq "$2"
}
# Erfolg, wenn Version $1 älter ist als $2: Major.Minor.Patch als Zahlen; bei gleichen Zahlen
# ist eine Vorabversion (-rc1) älter als die Version ohne Zusatz.
older() {
  a=${1%%-*} b=${2%%-*}
  a1=${a%%.*} rest=${a#*.} a2=${rest%%.*} a3=${rest#*.}
  b1=${b%%.*} rest=${b#*.} b2=${rest%%.*} b3=${rest#*.}
  for pair in "$a1 $b1" "$a2 $b2" "$a3 $b3"; do
    [ "${pair% *}" -lt "${pair#* }" ] && return 0
    [ "${pair% *}" -gt "${pair#* }" ] && return 1
  done
  # Gleiche Zahlen: Eine Vorabversion ist älter als die Version ohne Zusatz; zwei Vorabversionen
  # vergleicht das Skript als Text (rc1 vor rc2). Im Zweifel gilt sie als älter.
  case "$1" in
    *-*) case "$2" in
      *-*) [ "${1#*-}" = "${2#*-}" ] && return 1
        expr "x${2#*-}" \< "x${1#*-}" >/dev/null && return 1
        return 0 ;;
      *) return 0 ;;
    esac ;;
  esac
  return 1
}

# --- 1. Angaben prüfen; noch wird nichts verändert ---------------------------------------
platform='' sums='' host='' code='' token_file='' label='' yes=no from_stdin=no
signers='' downgrade=no key='' key_stdin=no key_file=''
while [ $# -gt 0 ]; do
  case "$1" in
    --yes) yes=yes; shift; continue ;;
    --code-stdin) from_stdin=yes; shift; continue ;;
    --key-stdin) key_stdin=yes; shift; continue ;;
    --allow-downgrade) downgrade=yes; shift; continue ;;
    --platform | --sums-sha256 | --host | --token-file | --host-label | --allowed-signers | --key-file)
      [ $# -ge 2 ] || fail "$1 braucht einen Wert" ;;
    *) fail "unbekannte Angabe: $1 (Code, Schlüssel und Kennung gehören nie auf die Kommandozeile)" ;;
  esac
  case "$1" in
    --platform) platform=${2%/} ;;
    --sums-sha256) sums=$2 ;;
    --host) host=$2 ;;
    --token-file) token_file=$2 ;;
    --host-label) label=$2 ;;
    --allowed-signers) signers=$2 ;;
    --key-file) key_file=$2 ;;
  esac
  shift 2
done
if [ "$from_stdin" = yes ]; then
  IFS= read -r code || [ -n "$code" ] || fail "kein Einmal-Code auf der Standardeingabe"
  code=$(printf '%s' "$code" | tr -d '\r ')
fi
# Ein Einrichtungsschlüssel: nie neben einem Code, einem Host oder einer Kennung.
if [ "$key_stdin" = yes ] || [ -n "$key_file" ]; then
  [ "$from_stdin$host$token_file" = no ] \
    || fail "der Einrichtungsschlüssel steht allein: ohne --code-stdin, --host und --token-file"
  [ "$key_stdin" = no ] || [ -z "$key_file" ] || fail "--key-stdin oder --key-file, nicht beides"
  if [ "$key_stdin" = yes ]; then
    IFS= read -r key || [ -n "$key" ] || fail "kein Einrichtungsschlüssel auf der Standardeingabe"
  else
    [ -f "$key_file" ] && [ -r "$key_file" ] || fail "--key-file: $key_file lässt sich nicht lesen"
    IFS= read -r key < "$key_file" || [ -n "$key" ] || fail "$key_file ist leer"
  fi
  key=$(printf '%s' "$key" | tr -d '\r ')
  matches "$key" '^smk_[0-9a-f]{16}_[A-Za-z0-9_-]{43}$' || fail "kein Einrichtungsschlüssel der Plattform erhalten"
  # Der Name des Servers in der Plattform: --host-label, sonst sein Hostname.
  [ -n "$label" ] || label=$(uname -n)
  matches "$label" '^[A-Za-z0-9._-][A-Za-z0-9 ._-]{0,62}$' \
    || fail "der Hostname taugt nicht als Name in der Plattform; --host-label NAME angeben (1 bis 63 Zeichen aus Buchstaben, Ziffern, Leerzeichen, Punkt, Unterstrich, Bindestrich)"
fi
matches "$platform" '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$' \
  || fail "--platform muss eine https-Adresse ohne Pfad sein"
matches "$sums" '^[0-9a-f]{64}$' || fail "--sums-sha256 fehlt oder ist keine SHA-256"
if [ -n "$code$host" ]; then
  matches "$code" '^sme_[0-9a-f]{16}_[A-Za-z0-9_-]{43}$' || fail "kein Einmal-Code der Plattform erhalten"
  matches "$host" '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' || fail "--host fehlt oder ist keine Kennung eines Hosts"
fi
[ -z "$label" ] || matches "$label" '^[A-Za-z0-9 ._-]{1,63}$' \
  || fail "--host-label: 1 bis 63 Zeichen aus Buchstaben, Ziffern, Leerzeichen, Punkt, Unterstrich, Bindestrich"
[ "$(id -u)" = 0 ] || fail "bitte als root ausführen (sudo)"
[ "$(uname -s)" = Linux ] && [ -d /run/systemd/system ] || fail "nötig ist Linux mit systemd"
# Die Pakete liest der Collector aus der Datenbank von dpkg. Ohne sie bliebe das Wichtigste
# unerfasst, und die Plattform hielte den Host trotzdem für erfasst.
[ -r /var/lib/dpkg/status ] \
  || fail "keine Paketdatenbank von dpkg gefunden. Unterstützt sind Debian, Ubuntu und davon abgeleitete Systeme; auf anderen (Red Hat, Rocky, Alma, SUSE, Alpine) erfasst der Collector keine Pakete"
for tool in curl sha256sum getent systemctl systemd-run systemd-sysusers; do
  command -v "$tool" >/dev/null || fail "$tool fehlt"
done
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "Prozessor $(uname -m) wird nicht unterstützt (amd64, arm64)" ;;
esac
[ -n "$code" ] || [ -n "$key" ] || [ -n "$token_file" ] || [ -s "$ETC/token" ] \
  || fail "dieser Server hat noch keine Kennung: in der Plattform am Host „Erfassung einrichten“ wählen und den Befehl von dort ausführen"
if [ -n "$signers" ]; then
  command -v ssh-keygen >/dev/null \
    || fail "ssh-keygen fehlt, damit lässt sich die Signatur nicht prüfen: sudo apt-get install openssh-client; nichts wurde installiert"
  # Vor OpenSSH 8.1 kennt ssh-keygen kein -Y verify, vor 8.2 keine Hardware-Schlüssel.
  case "$(ssh -V 2>&1)" in
    OpenSSH_[1-7].* | OpenSSH_8.[01]*)
      fail "OpenSSH ab 8.2 nötig, um die Signatur zu prüfen (vorhanden: $(ssh -V 2>&1 | cut -d ',' -f 1)); nichts wurde installiert" ;;
  esac
  [ -f "$signers" ] && [ -r "$signers" ] || fail "--allowed-signers: $signers lässt sich nicht lesen"
  grep -Eq "$KEY_LINE" "$signers" || fail "--allowed-signers: $signers nennt keinen Veröffentlichungsschlüssel"
  if grep -Ev '^(#.*)?$' "$signers" | grep -Evq "$KEY_LINE"; then
    fail "--allowed-signers: $signers hat eine Zeile, die kein Veröffentlichungsschlüssel ist"
  fi
fi
# Nie still zurück auf eine ältere Version: Eine alte Version mit bekannter Lücke ist auch dann
# alt, wenn ihre Signatur stimmt.
if [ -x "$BIN" ]; then
  installed=$("$BIN" version 2>/dev/null | cut -d ' ' -f 2) || installed=''
  if matches "$installed" '^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,32})?$'; then
    if older "$VERSION" "$installed"; then
      [ "$downgrade" = yes ] \
        || fail "installiert ist Version $installed, dieses Skript bringt die ältere Version $VERSION. Zurück auf eine ältere Version nur mit --allow-downgrade; nichts wurde verändert"
      say "Zurück von Version $installed auf $VERSION (--allow-downgrade)."
    fi
  else
    # Unlesbar heißt nicht „älter“: ohne Schalter nichts ersetzen.
    [ "$downgrade" = yes ] \
      || fail "die installierte Version ließ sich nicht lesen ($BIN version); ersetzen nur mit --allow-downgrade; nichts wurde verändert"
    say "Die installierte Version ließ sich nicht lesen; sie wird ersetzt (--allow-downgrade)."
  fi
fi

# --- 2. Laden und prüfen: Signatur, dann die Liste der Prüfsummen gegen den Wert aus der ----
# Plattform, dann jede Datei gegen die Liste
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT TERM
base="$platform/collector/$VERSION"
fetch() {
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --max-redirs 0 \
    --connect-timeout 20 --max-time 300 --output "$work/$1" "$base/$1" \
    || fail "$base/$1 ließ sich nicht laden; nichts wurde installiert"
}
say "Lade Version $VERSION von $platform"
fetch SHA256SUMS
if [ -n "$signers" ]; then
  # Geprüft wird die Liste, die dieses Skript selbst geladen hat und gleich verwendet.
  grep -E "$KEY_LINE" "$signers" > "$work/allowed_signers"
  fetch SHA256SUMS.sig
  good=$(ssh-keygen -Y verify -f "$work/allowed_signers" -I "$PRINCIPAL" -n "$NAMESPACE" \
    -s "$work/SHA256SUMS.sig" < "$work/SHA256SUMS" 2>&1) \
    || fail "die Signatur von SHA256SUMS gilt nicht mit dem Schlüssel aus dem Befehl ($good); nichts wurde installiert"
  say "Signatur stimmt: $good"
fi
actual=$(sha256sum "$work/SHA256SUMS" | cut -d ' ' -f 1)
[ "$actual" = "$sums" ] \
  || fail "SHA256SUMS hat die Prüfsumme $actual, erwartet war $sums; nichts wurde installiert"
files="inventory-collector-linux-$arch inventory-collector.service inventory-collector.timer inventory-collector-discover.service sysusers.d-inventory-collector.conf NOTICE"
: > "$work/expected"
for file in $files; do
  fetch "$file"
  grep -E "^[0-9a-f]{64}  $file\$" "$work/SHA256SUMS" >> "$work/expected" \
    || fail "$file fehlt in SHA256SUMS; nichts wurde installiert"
done
(cd "$work" && sha256sum --check --quiet expected) \
  || fail "eine Datei stimmt nicht mit SHA256SUMS überein; nichts wurde installiert"
say "Prüfsummen stimmen."

# --- 3. Programm, Benutzer, Verzeichnisse, Konfiguration: alles, was die Kennung braucht ---
install -o root -g root -m 0755 "$work/inventory-collector-linux-$arch" "$BIN.new"
mv -f "$BIN.new" "$BIN"
# Lizenzgeber und die Lizenz der Standardbibliothek von Go, die im Programm steckt.
install -d -o root -g root -m 0755 /usr/local/share/doc /usr/local/share/doc/inventory-collector
install -o root -g root -m 0644 "$work/NOTICE" /usr/local/share/doc/inventory-collector/NOTICE
install -d -o root -g root -m 0755 /etc/sysusers.d
install -o root -g root -m 0644 "$work/sysusers.d-inventory-collector.conf" /etc/sysusers.d/inventory-collector.conf
systemd-sysusers /etc/sysusers.d/inventory-collector.conf \
  || fail "der Benutzer inventory-collector ließ sich nicht anlegen (systemd-sysusers)"
install -d -o root -g root -m 0755 "$ETC"
# Zustand und Protokoll legt systemd beim ersten Start an; check-config will sie schon sehen.
install -d -o inventory-collector -g inventory-collector -m 0750 /var/lib/inventory-collector /var/log/inventory-collector
if [ -f "$ETC/config.json" ]; then
  say "Konfiguration $ETC/config.json bleibt, wie sie ist."
else
  printf '{\n  "platform_url": "%s",\n  "token_file": "%s/token",\n  "host_label": "%s"\n}\n' \
    "$platform" "$ETC" "${label:-server}" > "$work/config.json"
  install -o root -g root -m 0644 "$work/config.json" "$ETC/config.json"
  say "Konfiguration angelegt: $ETC/config.json"
fi

# --- 4. Kennung: Einmal-Code einlösen und sofort ablegen ------------------------------------
token='' via_key=no key_kept=no
if [ -n "$code" ]; then
  # Liegt schon eine Kennung da (zum Beispiel ein zweiter Aufruf desselben Befehls nach einem
  # Abbruch), führt „Collector aktualisieren“ weiter; ein neuer Code sperrte sie.
  if [ -s "$ETC/token" ]; then
    refused="der Einmal-Code wurde nicht angenommen (abgelaufen, schon benutzt oder für einen anderen Host). Auf diesem Server liegt schon eine Kennung ($ETC/token): in der Plattform am Host „Collector aktualisieren“ wählen und diesen Befehl ausführen, er behält die Kennung. Einen neuen Code nur erzeugen, wenn die Kennung ersetzt werden soll"
  else
    refused="der Einmal-Code wurde nicht angenommen (abgelaufen, schon benutzt oder für einen anderen Host); in der Plattform einen neuen erzeugen"
  fi
  # Über die Standardeingabe von curl, nicht als Argument: printf ist ein Teil der Shell.
  token=$(printf '{"code":"%s","host":"%s"}' "$code" "$host" \
    | curl --proto '=https' --tlsv1.2 --fail --silent --max-redirs 0 --connect-timeout 20 \
      --max-time 60 --header 'content-type: application/json' --data-binary @- \
      "$platform/v1/enrollments") \
    || fail "$refused"
  code=''
elif [ -n "$key" ] && [ -s "$ETC/token" ]; then
  # Ein zweiter Lauf (Ansible, cloud-init nach einem Neustart): Der Server hat schon seine
  # Kennung, ein weiterer Host entstünde nur doppelt. Der Schlüssel bleibt ungenutzt. Gilt die
  # Kennung nicht mehr (verfallen, widersprochen), sagt das der erste Lauf unten.
  key=''
  key_kept=yes
  say "Kennung vorhanden: /token bleibt, der Einrichtungsschlüssel wird nicht eingelöst."
elif [ -n "$key" ]; then
  # Der Schlüssel gegen eine Kennung für einen neuen Host des Systems, benannt nach $label;
  # ein Name, den es beim Kunden schon gibt, bekommt eine Nummer. Über die Standardeingabe von
  # curl, nicht als Argument. Viele Server zugleich: Antwortet die Plattform 429 oder 503,
  # wiederholt curl nach ihrer Wartezeit (Retry-After).
  token=$(printf '{"key":"%s","label":"%s"}' "$key" "$label" \
    | curl --proto '=https' --tlsv1.2 --fail --silent --max-redirs 0 --connect-timeout 20 \
      --max-time 60 --retry 8 --retry-max-time 900 \
      --header 'content-type: application/json' --data-binary @- \
      "$platform/v1/enrollments") \
    || fail "der Einrichtungsschlüssel wurde nicht angenommen (abgelaufen, widerrufen oder aufgebraucht); in der Plattform einen neuen erzeugen"
  key=''
  via_key=yes
elif [ -n "$token_file" ]; then
  IFS= read -r token < "$token_file" || [ -n "$token" ] || fail "$token_file ist leer"
fi
check_value=''
if [ -n "$token" ]; then
  matches "$token" '^smi_[0-9a-f]{16}_[A-Za-z0-9_-]{43}$' || fail "keine Kennung der Plattform erhalten"
  printf '%s\n' "$token" > "$ETC/token.new"
  # Prüfwert der Einrichtung: acht Zeichen aus der Kennung, die nur dieser Server und die
  # Plattform kennen; bei einer Einrichtung über einen Einrichtungslink auf dessen Seite
  # einzutragen. SHA-256 über ein festes Präfix und die SHA-256 der Kennung.
  sum=$(printf '%s' "$token" | sha256sum | cut -d ' ' -f 1)
  sum=$(printf 'secmon-check-value:%s' "$sum" | sha256sum | cut -c 1-8 | tr 'abcdef' 'ABCDEF')
  check_value="$(printf '%s' "$sum" | cut -c 1-4)-$(printf '%s' "$sum" | cut -c 5-8)"
  sum=''
  token=''
  chown inventory-collector:inventory-collector "$ETC/token.new"
  chmod 0600 "$ETC/token.new"
  mv -f "$ETC/token.new" "$ETC/token"
  say "Kennung gespeichert: $ETC/token (nur für den Dienst lesbar)."
fi

# --- 5. Dienst und Timer; im Netz nur die Plattform -----------------------------------------
# Der Name der Plattform wird jetzt aufgelöst und für den Dienst festgehalten: Er erreicht
# genau diese Adressen und braucht keinen DNS. Ändert sich die Adresse: erneut ausführen.
name=${platform#https://}
name=${name%:*}
addresses=$(getent ahosts "$name" | cut -d ' ' -f 1 | sort -u | head -n 8)
[ -n "$addresses" ] || fail "$name lässt sich nicht auflösen"
: > "$work/hosts"
{
  say '[Service]'
  say "# Von install.sh geschrieben: Adressen von $name bei der Installation."
  say "BindReadOnlyPaths=$ETC/hosts:/etc/hosts"
  say 'IPAddressAllow='
  for address in $addresses; do say "IPAddressAllow=$address"; done
} > "$work/network.conf"
for address in $addresses; do say "$address $name" >> "$work/hosts"; done
install -o root -g root -m 0644 "$work/hosts" "$ETC/hosts"
install -o root -g root -m 0644 "$work/inventory-collector.service" "$work/inventory-collector.timer" \
  "$work/inventory-collector-discover.service" "$UNITS/"
install -d -o root -g root -m 0755 "$UNITS/inventory-collector.service.d"
install -o root -g root -m 0644 "$work/network.conf" "$UNITS/inventory-collector.service.d/network.conf"
# Ergebnis der Suche nach Anwendungen: schreibt nur root, lesen darf der Dienst.
install -d -o root -g inventory-collector -m 2750 "$FOUND"
systemctl daemon-reload
"$BIN" check-config || fail "die Konfiguration ist nicht in Ordnung (siehe oben)"

# --- 6. Anwendungen finden: nur lesen, nichts ausführen, kein Netz ---------------------------
if systemctl start inventory-collector-discover.service; then
  value() { sed -n "s/^$1=//p" "$FOUND/current/summary.txt"; }
  names=$(value labels | sed 's/,/, /g')
  say "Gefunden: $(value applications) Anwendungen${names:+ ($names)}, $(value packages) Pakete."
  [ -z "$(value runtimes)" ] || say "Laufzeiten: $(value runtimes | sed 's/,/, /g')."
  case "$(value containers)" in
    not_collected) say "Container: Docker gefunden, aber nicht erhoben. Dafür den Timer der Containerliste einrichten (README des Collectors, „Containerliste“)." ;;
    collected) say "Container: aus der Containerliste." ;;
  esac
  [ "$(value limited)" != true ] || say "Hinweis: Grenzen der Suche erreicht, nicht alle Orte angesehen."
  skipped_persons=$(value skipped_persons)
  [ "${skipped_persons:-0}" = 0 ] || say "Nicht durchsucht: $skipped_persons Heimatverzeichnisse von Personen mit Lockfiles. Freigeben mit \"discovery_include\" in $ETC/config.json (zum Beispiel [\"/home/deploy\"]), ausschließen mit \"discovery_exclude\"."
  copy_failed=$(value copy_failed)
  [ "${copy_failed:-0}" = 0 ] || say "Nicht kopiert: $copy_failed Lockfiles (geändert während der Suche, oder die Kopie ließ sich nicht schreiben; Gründe: journalctl -u inventory-collector-discover.service). Die nächste Suche versucht es erneut; bis dahin meldet der Collector die Suche als unvollständig."
  say "Gefundene Anwendungen werden in der Plattform am Host einem System zugeordnet; bis dahin übernimmt die Plattform sie nicht."
else
  say "Die Suche nach Anwendungen ist gescheitert (journalctl -u inventory-collector-discover.service); gesendet werden Betriebssystem und Pakete."
fi

# --- 7. Probelauf: in derselben Sandbox wie der Dienst; zeigt, was gesendet würde -----------
# Eine einmalige Einheit mit dem Benutzer und den eingebundenen Dateien des Dienstes, ohne
# Netz: Sie sieht genau, was der Dienst sieht. systemd-run wartet, bis sie fertig ist (ohne
# --wait und --pipe, die einen D-Bus brauchen).
binds=$(systemctl show --property BindReadOnlyPaths --value inventory-collector.service)
rm -f "$work/preview.json" "$work/preview.log"
systemd-run --quiet --collect --property Type=oneshot \
  --property User=inventory-collector --property Group=inventory-collector \
  --property TemporaryFileSystem=/:ro --property "BindReadOnlyPaths=$binds" \
  --property MountAPIVFS=yes --property ProtectProc=invisible --property ProcSubset=pid \
  --property PrivateNetwork=yes --property NoNewPrivileges=yes \
  --property "StandardOutput=file:$work/preview.json" \
  --property "StandardError=file:$work/preview.log" \
  "$BIN" print --pretty \
  || { cat "$work/preview.log" >&2 || true; fail "der Probelauf ist gescheitert"; }
install -o root -g root -m 0600 "$work/preview.json" "$ETC/preview.json"
say "Probelauf ($("$BIN" version)):"
sed 's/^/  /' "$work/preview.log"
say "Vollständig, was gesendet würde: $ETC/preview.json"

# --- 8. Senden erst nach Bestätigung ---------------------------------------------------------
send=$yes
if [ "$send" = no ] && tty_ok; then
  printf 'Jetzt senden und den täglichen Lauf einschalten? [j/N] ' > /dev/tty
  IFS= read -r answer < /dev/tty || answer=''
  case "$answer" in j | J | ja | Ja | y | Y | yes) send=yes ;; esac
fi
if [ "$send" = no ]; then
  say "Nichts gesendet. Später einschalten mit:"
  say "  sudo systemctl enable --now inventory-collector.timer && sudo systemctl start inventory-collector.service"
  show_check_value
  exit 0
fi
systemctl enable --now inventory-collector.timer
if ! systemctl start inventory-collector.service; then
  journalctl --unit inventory-collector.service --lines 20 --no-pager --output cat >&2 || true
  # Mit einem Einrichtungsschlüssel und einer Kennung, die die Plattform nicht mehr annimmt:
  # Die Einrichtung dieses Servers ist verfallen oder widersprochen. Ohne Geheimnis gesagt.
  if [ "$key_kept" = yes ] && tail -n 1 /var/log/inventory-collector/collector.log 2>/dev/null | grep -q unauthorized; then
    fail "die Kennung dieses Servers gilt nicht mehr (Einrichtung ohne Prüfwert verfallen oder widersprochen); der Einrichtungsschlüssel wurde nicht eingelöst. Neu einrichten: sudo rm $ETC/token, dann diesen Befehl erneut ausführen (mit einem gültigen Schlüssel)"
  fi
  fail "der erste Lauf ist gescheitert (siehe oben; Anleitung: Fehlersuche)"
fi
say "Gesendet. Protokoll des Collectors:"
tail -n 2 /var/log/inventory-collector/collector.log | sed 's/^/  /'
say "Der Dienst läuft ab jetzt täglich. In der Plattform zeigt der Host „verbunden“, sobald die Bestandsaufnahme verarbeitet ist."
show_check_value
