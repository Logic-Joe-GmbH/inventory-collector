#!/bin/sh
# Installiert oder aktualisiert den Inventory Collector auf diesem Server: Debian, Ubuntu und
# davon abgeleitete Systeme mit systemd und dpkg. Den fertigen Befehl zeigt die Plattform am
# Host unter Erfassung einrichten; dieselben Schritte einzeln zeigt sie dort unter Schritt
# für Schritt.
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
#                       installiert wird. Pflicht ab 0.6.
#   --collect LISTE     durch Komma getrennt, leer nur System und Pakete
#   --names | --no-names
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
#   --yes               ohne Rückfrage senden und den täglichen Lauf einschalten
#
# Weder Code, Schlüssel noch Kennung stehen auf der Kommandozeile oder in einer Ausgabe.
# Installiert wird nur der Collector. Ein zweiter Aufruf aktualisiert; entfernen mit uninstall.sh.
set -efu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
umask 077

VERSION='@VERSION@'
ETC=/etc/inventory-collector
FOUND=/var/lib/inventory-collector-discovery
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
    say "Eingerichtet mit einem Einrichtungsschlüssel: den Prüfwert in der Plattform unter Warten auf den Prüfwert eintragen (Kundenportal: Server). Ohne ihn zählt kein Bestand; nach 24 Stunden verfällt die Einrichtung."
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
signers='' collect=- names=- key='' key_stdin=no key_file=''
while [ $# -gt 0 ]; do
  case "$1" in
    --yes) yes=yes; shift; continue ;;
    --code-stdin) from_stdin=yes; shift; continue ;;
    --key-stdin) key_stdin=yes; shift; continue ;;
    --no-names | --names)
      [ "$names" = - ] || fail "Namenswahl doppelt"
      names=true
      if [ "$1" = --names ]; then names=false; fi
      shift; continue ;;
    --collect)
      [ $# -ge 2 ] || fail "Auswahl fehlt oder doppelt"
      [ "$collect" = - ] || fail "Auswahl fehlt oder doppelt"
      collect=$2
      case "$collect" in *[!a-z,]*|,*|*,|*,,*) fail "ungültige Auswahl" ;; esac
      seen=,
      rest=$collect
      while [ -n "$rest" ]; do
        item=${rest%%,*}
        case "$item" in
          applications|cms|containers|runtimes|tools|programs|processes|resources|ports) ;;
          *) fail "unbekannte Auswahl" ;;
        esac
        case "$seen" in *,"$item",*) fail "doppelte Auswahl" ;; esac
        seen=$seen$item,
        case "$rest" in *,*) rest=${rest#*,} ;; *) rest='' ;; esac
      done
      shift 2; continue ;;
    --platform | --sums-sha256 | --host | --token-file | --host-label | --allowed-signers | --key-file)
      [ $# -ge 2 ] || fail "$1 braucht einen Wert" ;;
    *) fail "unbekannte Angabe (Code, Schlüssel und Kennung gehören nie auf die Kommandozeile)" ;;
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
[ "$(id -u)" = 0 ] || fail "bitte als root ausführen (sudo)"
unsupported="Der lokale Collector $VERSION benötigt systemd 249 oder neuer. Erkannter Stand nicht ermittelbar. Es wurde nichts geändert. Verwenden Sie SSH oder einen Auszug."
[ "$(uname -s)" = Linux ] || fail "$unsupported"
[ -d /run/systemd/system ] || fail "$unsupported"
version=$(systemctl show --property=Version --value 2>/dev/null) || fail "$unsupported"
matches "$version" '^[1-9][0-9][0-9][0-9]?[0-9]?([.][0-9]+)*(-[0-9]+[A-Za-z0-9]*([.+~][A-Za-z0-9_]+)*)?$' || fail "$unsupported"
major=${version%%[!0-9]*}
[ "$major" -ge 249 ] || fail "Der lokale Collector $VERSION benötigt systemd 249 oder neuer. Erkannter Stand $major. Es wurde nichts geändert. Verwenden Sie SSH oder einen Auszug."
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
    [ -f "$key_file" ] || fail "--key-file: $key_file lässt sich nicht lesen"
    [ -r "$key_file" ] || fail "--key-file: $key_file lässt sich nicht lesen"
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
[ -n "$signers" ] || fail "Signatur erforderlich"
for tool in curl sha256sum getent systemctl systemd-run systemd-sysusers flock sync; do
  command -v "$tool" >/dev/null || fail "$tool fehlt"
done
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "Prozessor $(uname -m) wird nicht unterstützt (amd64, arm64)" ;;
esac
[ -n "$code" ] || [ -n "$key" ] || [ -n "$token_file" ] || [ -s "$ETC/token" ] \
  || fail "dieser Server hat noch keine Kennung: in der Plattform am Host Erfassung einrichten wählen und den Befehl von dort ausführen"
if [ -n "$signers" ]; then
  command -v ssh-keygen >/dev/null \
    || fail "ssh-keygen fehlt, damit lässt sich die Signatur nicht prüfen: sudo apt-get install openssh-client; nichts wurde installiert"
  # Vor OpenSSH 8.1 kennt ssh-keygen kein -Y verify, vor 8.2 keine Hardware-Schlüssel.
  case "$(ssh -V 2>&1)" in
    OpenSSH_[1-7].* | OpenSSH_8.[01]*)
      fail "OpenSSH ab 8.2 nötig, um die Signatur zu prüfen (vorhanden: $(ssh -V 2>&1 | cut -d ',' -f 1)); nichts wurde installiert" ;;
  esac
  [ -f "$signers" ] || fail "--allowed-signers: $signers lässt sich nicht lesen"
  [ -r "$signers" ] || fail "--allowed-signers: $signers lässt sich nicht lesen"
  grep -Eq "$KEY_LINE" "$signers" || fail "--allowed-signers: $signers nennt keinen Veröffentlichungsschlüssel"
  if grep -Ev '^(#.*)?$' "$signers" | grep -Evq "$KEY_LINE"; then
    fail "--allowed-signers: $signers hat eine Zeile, die kein Veröffentlichungsschlüssel ist"
  fi
fi

# Schritt 1
[ ! -L /usr ] || fail "unsicherer Pfad"
[ ! -L /usr/local ] || fail "unsicherer Pfad"
[ -d /usr/local ] || fail "unsicherer Pfad"
for entry in /usr /usr/local; do
  case "$(stat -c '%u:%a' "$entry")" in 0:[0-7][0145][0145]) ;; *) fail "unsicherer Pfad" ;; esac
done
# Staging on the installation filesystem also works with noexec /tmp.
work=$(mktemp -d /usr/local/.collector.XXXXXXXX)
work_id=$(stat -c '%d:%i' "$work")
files='@FILES@'
cleanup() {
  result=$?
  if [ "$result" != 0 ] && [ -f "$ETC/discovery-migration.pending" ]; then
    say "Besitzwechsel offen. Nach Klärung dieselbe Einrichtung wiederholen." >&2
  fi
  if [ ! -L "$work" ] && [ "$(stat -c '%d:%i:%u:%a' "$work")" = "$work_id:0:700" ]; then
    (
      cd "$work" || exit 1
      for staged_file in $files SHA256SUMS SHA256SUMS.sig allowed_signers expected accounts uid \
          hosts network.conf config.json token.new check-config.txt preview.json preview.log; do
        if [ ! -L "$staged_file" ] && [ -f "$staged_file" ] && [ "$(stat -c %h "$staged_file")" = 1 ]; then
          unlink "$staged_file"
        fi
      done
    )
    rmdir "$work" || say "Fremder Inhalt im Arbeitsverzeichnis bleibt erhalten." >&2
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
base="$platform/collector/$VERSION"
fetch() {
  curl -q --proto '=https' --tlsv1.2 --fail --silent --show-error --max-redirs 0 \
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
    || fail "die Signatur von SHA256SUMS gilt nicht mit dem Schlüssel aus dem Befehl"
  say "Signatur stimmt: $good"
fi
actual=$(sha256sum "$work/SHA256SUMS" | cut -d ' ' -f 1)
[ "$actual" = "$sums" ] \
  || fail "SHA256SUMS hat die Prüfsumme $actual, erwartet war $sums; nichts wurde installiert"

for file in $files; do fetch "$file"; done
# The build expands this closed, space-separated list. Globbing is disabled.
# shellcheck disable=SC2086
(cd "$work" && sha256sum -- $files > expected && cmp -s expected SHA256SUMS) || fail "unvollständige oder falsche Lieferung"
cmp -s "$0" "$work/install.sh" || fail "Einrichtung weicht von der signierten Fassung ab"
set -- --library
# shellcheck disable=SC1091
. "$work/uninstall.sh"
lock
helper=$work/inventory-collector-linux-$arch
chmod 0700 "$helper"
sh "$work/$CHECK" --version-only || fail "$unsupported"

# File digests from previous releases.
legacy_file() {
    regular "$1" 0 || return 1
    case "$2:$(digest "$1")" in
        NOTICE:8225deefca8fdb3dd8789c78e4ba034723993b64f21e980cc599a654c9328432) return 0 ;;
        inventory-collector-discover.service:0e77361703e93286eab5f6e034a06f6d5b68d5b04ea1dc7ab8b35cf1c2129a04) return 0 ;;
        inventory-collector-discover.service:7ea143f581e83ba80e77febd180dda57f80cf06611d6eb352163786b359a49cd) return 0 ;;
        inventory-collector-linux-amd64:371fbf238a480546db1de6e26b8832b2c824cd2f33f9851276caf0b56b3d28b8) return 0 ;;
        inventory-collector-linux-amd64:51a9c644de63799b52f404835a10d659c820b470eb1eeab091047ffbbae12c67) return 0 ;;
        inventory-collector-linux-amd64:52eeba5b35066d0e1b49daabcc41afd1fa443cf91b928ff75ae51a5fa4366a32) return 0 ;;
        inventory-collector-linux-amd64:52feb86c8ba911667a92be59f24f7bd5c956c93af4bf10de4089ff1faa35ec8d) return 0 ;;
        inventory-collector-linux-amd64:7d7e0dc1f67171c843f6785b63b0310da937a65e9369dca95b200b8b52e0bb85) return 0 ;;
        inventory-collector-linux-amd64:869e2dc4772a7d3591fdc4c609b2cf24c9c008129404bdfe8ef0c4cbf061c447) return 0 ;;
        inventory-collector-linux-amd64:87da343233b4186a68edcd07fb844424697c5b43ccac0a3351382cdc648a83ad) return 0 ;;
        inventory-collector-linux-amd64:9adfad44058315c67971bd42ec1d059ff14c779c385bdff85b77a9c80bf92146) return 0 ;;
        inventory-collector-linux-amd64:ab80171bfb5ed9d21d27fd2960e0cfbd0f469b46648b9146203b65cde6b12ec8) return 0 ;;
        inventory-collector-linux-amd64:cc05cb0c348dc6c0e762f4b380a08ecc4f26a4c8c06e7ebc2f783b3abcdb02b3) return 0 ;;
        inventory-collector-linux-amd64:d6de4462df8a7c3f7877fe22718c6aacde00ceda249350a0781b24508eab4f83) return 0 ;;
        inventory-collector-linux-amd64:d8316a97a5ea3b9e605921f6614a72335a494daa7c449f25811dcf87470b0352) return 0 ;;
        inventory-collector-linux-amd64:db6d409230fb49c9b74c116dea67b56169180273fcde80deac58c786dcd4348a) return 0 ;;
        inventory-collector-linux-amd64:df3a13fcf8ac2a3439a5f8dbfacb5a9a43f8e46b1af65be8c32cc04120f3f41e) return 0 ;;
        inventory-collector-linux-amd64:e7cee81b8c319deebdf1e430d81b926389d52927300ea47195749cfaefd01a29) return 0 ;;
        inventory-collector-linux-arm64:08847215281ce1bc596d23c830325e4b6e6e88913f14ed9799404918f2ce2afc) return 0 ;;
        inventory-collector-linux-arm64:18f347e7ca02e80991c40e49fd51f93eeb79a702e913a3c32969d090b7923fe6) return 0 ;;
        inventory-collector-linux-arm64:19b2ad70c2e6c4d2de6dced0efd0c8d034d98e8d2435eb169ac084d4f7baf644) return 0 ;;
        inventory-collector-linux-arm64:4003b7a45f86c4a3e4f084a5ce3dc69f7973458e9237a26ded42ba3538156424) return 0 ;;
        inventory-collector-linux-arm64:51d3009f4b984289c78a41afbecc4a230f799b4a514d1e8b5e5019726be7c659) return 0 ;;
        inventory-collector-linux-arm64:57e564ab899f433d12fee19c2c1cf7fa3f0bec7c1795f32a46e9b26196c3a73d) return 0 ;;
        inventory-collector-linux-arm64:6fe8fa45571b8b051e4c0de1cceb54cd93735de678925813ed0607aed4bbe06f) return 0 ;;
        inventory-collector-linux-arm64:76629033de3a42a06e810d77723c99cba74ee4c57b1c8a904f22e985199468e8) return 0 ;;
        inventory-collector-linux-arm64:8872819ea15f57e4206500040b3f1b8e7b124c43475f09b7347057c3a5475340) return 0 ;;
        inventory-collector-linux-arm64:95772bb44055afe19a6885bfe3c1be04276a15e65dc45d431b1a73d26dcf4e93) return 0 ;;
        inventory-collector-linux-arm64:adb80e676192c145d60a9b8375ca291759e2c3fec443754dedf0b233d481c085) return 0 ;;
        inventory-collector-linux-arm64:e2cc530241f2aabb7980949a1ae42b676640bcf12950281578d01dad26109fda) return 0 ;;
        inventory-collector-linux-arm64:eafce68e5ce6704d142c567896807078934b16c2963ac6076a1cd88ddb5d8594) return 0 ;;
        inventory-collector-linux-arm64:f5da958fb72ae5d667d0cc764ca700c352950e59de52f27f1f73818ac852b2df) return 0 ;;
        inventory-collector-linux-arm64:f934428a06179f690b727a33d6d0d4672c7010fb5cf11ae486056588ec1f49d5) return 0 ;;
        inventory-collector.service:09a6be84f625702aca2b2c9091e700b4090c6fdddab6ec2c527dad36e445bec5) return 0 ;;
        inventory-collector.service:0ee0801c195718c1c0e978f5ea58e65bc45d03d72bba3bc76b2698de3a38d8d4) return 0 ;;
        inventory-collector.service:2a862c89c8ff601906b291094155a764cfe487257a5d01094c0b4c47e49c38b8) return 0 ;;
        inventory-collector.service:658cc90c46000853926e8c42804a39f572040e8ee81257c5a1ec64e4f81a01bc) return 0 ;;
        inventory-collector.service:a36c203c26b56507011b98388877097ff917d22a9a7119a7a51422b80aee7a1c) return 0 ;;
        inventory-collector.service:a80bf849cd97f0cc1c355343fc08c09b6232e0ca518aabe2409b1b8117b75613) return 0 ;;
        inventory-collector.service:d0f2ea560870235176fdc5173d9b5a517b8080033b2f8babab8cd6f9152c238d) return 0 ;;
        inventory-collector.timer:b0bccb5bb844f1ba65f5ee10433846cdc74340b62ff80efc17442b4e4b4c09a9) return 0 ;;
        sysusers.d-inventory-collector.conf:456c964844c6de0943cc46aaa38d54b59ab057827014da2fbae068d7485b7273) return 0 ;;
        *) return 1 ;;
    esac
}

# Schritt 2
legacy=no
known=no
if exists "$REC"; then
    [ "$(stat -c '%u:%g:%a' "$REC")" = 0:0:700 ] || fail "unsicherer Installationsvermerk"
    recorded format 1 || fail "fremder Installationsvermerk"
    if exists "$REC/removing"; then fail "zuerst Entfernung abschließen"; fi
    known=yes
    if regular "$REC/version" 0; then
        installed=$(cat "$REC/version")
        matches "$installed" '^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,32})?$' || fail "Versionsvermerk ungültig"
        if older "$VERSION" "$installed"; then fail "neuere Version installiert"; fi
    fi
fi
if legacy_file "$BIN" "inventory-collector-linux-$arch" && legacy_file "$SYS" sysusers.d-inventory-collector.conf; then legacy=yes; fi
if recorded legacy yes; then legacy=yes; fi
# Imported files from interrupted older releases may have different versions.
compatible() {
    if exists "$1" && ! owned "$1"; then
        if [ "$legacy" != yes ] || ! legacy_file "$1" "$2"; then
            fail "$1 ist fremd oder geändert. Änderungen in ein Drop-in übernehmen, Original wiederherstellen und erneut aufrufen."
        fi
    fi
}
compatible "$BIN" "inventory-collector-linux-$arch"
compatible "$SYS" sysusers.d-inventory-collector.conf
compatible "$DOC/NOTICE" NOTICE
compatible "$DOC/LICENSE" LICENSE
compatible "$LIB/$CHECK" "$CHECK"
for unit in $HOST_UNITS; do
    compatible "$UNITS/$unit" "$unit"
    if [ "$legacy" = yes ] && legacy_file "$UNITS/$unit" "$unit"; then
        unit_links "$unit" || fail "fremder Verweis $unit"
    else
        own_unit "$unit" || fail "fremde Einheit $unit"
    fi
done
if [ "$known$legacy" = nono ]; then
    for target in "$ETC" "$LIB" "$DOC" "$FOUND" "$STATE" "$LOG" "$DROP"; do
        if exists "$target"; then fail "fremder Pfad $target"; fi
    done
fi
for target in "$ETC/config.json" "$ETC/preview.json" "$ETC/hosts" "$DROP/network.conf" "$ETC/discovery.uid" "$ETC/discovery.start" "$GATE"; do
    if exists "$target"; then regular "$target" 0 || fail "unsicherer Pfad $target"; fi
done
if [ "$known" = yes ]; then
    for target in "$DROP/network.conf" "$ETC/hosts" "$ETC/discovery.uid"; do
        if exists "$target" && ! owned "$target" && [ "$legacy" != yes ]; then
            fail "$target ist geändert. Eigene Angaben in ein Drop-in übernehmen und Original wiederherstellen."
        fi
    done
fi
if [ "$known" = no ] && [ "$legacy" = yes ]; then
    for target in "$ETC/discovery.uid" "$ETC/discovery.start" "$GATE"; do
        if exists "$target"; then fail "fremder Pfad $target"; fi
    done
    if exists "$DROP/network.conf"; then
        grep -q '^# Von install.sh geschrieben: Adressen von ' "$DROP/network.conf" || fail "fremdes Netzwerk-Drop-in"
    fi
fi
check_group() {
    if group=$(getent group "$1"); then
        gid=$(printf '%s\n' "$group" | cut -d: -f3)
        [ "$group" = "$1:x:$gid:" ] && grep -Fxq "$group" /etc/group || return 1
        recorded "$1.gid" "$gid" || recorded "$1.create" pending || { [ "$1" = "$MAIN" ] && [ "$legacy" = yes ] && getent passwd "$MAIN" >/dev/null; }
    else
        if exists "$REC/$1.gid"; then return 1; fi
    fi
}
check_user() {
    if getent passwd "$1" >/dev/null; then
        user_ok "$1" "$2" "$3" || return 1
        recorded "$1.uid" "$user_id" || recorded "$1.create" pending || { [ "$1" = "$MAIN" ] && [ "$legacy" = yes ]; }
    else
        if exists "$REC/$1.uid"; then return 1; fi
    fi
}
for group_name in "$MAIN" "$READ" "$DREAD"; do check_group "$group_name" || fail "fremde Gruppe $group_name"; done
check_user "$MAIN" "$MAIN" "Inventory collector" || fail "fremdes Konto $MAIN"
check_user "$DISC" "$READ" "Inventory discovery" || fail "fremdes Konto $DISC"
if exists "$ETC/token"; then
    regular "$ETC/token" "$(id -u "$MAIN")" || fail "unsichere Kennung"
    [ "$(stat -c %a "$ETC/token")" = 600 ] || fail "unsichere Kennung"
fi
for target in "$STATE" "$LOG"; do
    if exists "$target"; then
        [ -d "$target" ] || fail "unsicherer Pfad $target"
        [ ! -L "$target" ] || fail "unsicherer Pfad $target"
        [ "$(stat -c '%u:%g:%a' "$target")" = "$(id -u "$MAIN"):$(id -g "$MAIN"):750" ] || fail "unsicherer Pfad $target"
    fi
done
if exists "$FOUND"; then
    [ -d "$FOUND" ] || fail "fremdes Ausgabeverzeichnis"
    [ ! -L "$FOUND" ] || fail "fremdes Ausgabeverzeichnis"
elif [ "$legacy" = yes ] && exists "$UNITS/$MAIN-discover.service"; then
    fail "bisherige Ausgabe fehlt"
fi
if exists "$ETC/config.json"; then
    enabled=$("$helper" setup selection "$collect" "$names") || fail "ungültige Konfiguration"
else
    case ",$collect," in ,-,|*,containers,*) enabled=true ;; *) enabled=false ;; esac
fi
list_status
: "${list_phase:?}" "${list_owned:?}"
list=no
if [ "$list_phase" != ready ]; then list_check; fi
list_clear() {
    if [ "$list_phase" = ready ]; then check_user "$DOCKER" "$DREAD" "Inventory container list" || return 1; fi
    for list_unit in $LIST_UNITS; do own_unit "$list_unit" || return 1; done
    if exists "$LIST"; then owned "$LIST" || return 1; fi
    if exists "$DATA" && [ "$list_owned" = no ]; then return 1; fi
    if exists "$LIB/empty-containers-run" && ! recorded empty-containers-run managed; then return 1; fi
}
if ! list_clear; then
    [ "$list_phase" = ready ] || fail "fremde Listenreste"
    say "Fremder Listendienst oder fremdes Konto. Container bleiben unvollständig." >&2
    list_owned=no
elif [ "$enabled" = true ]; then
    if [ ! -L /run/docker.sock ] && [ -S /run/docker.sock ] && getent group docker >/dev/null; then
        list=yes
    else
        say "Kein lokales Docker mit Docker-Gruppe. Bei Bedarf Einrichtung wiederholen."
    fi
fi
if exists "$LIB/empty-run"; then recorded empty-run managed || fail "fremde Quelle"; fi
was_active=no
if exists "$UNITS/$MAIN.timer" && systemctl is-enabled --quiet "$MAIN.timer"; then was_active=yes; fi
if recorded enabled yes; then was_active=yes; fi
# Durable proof for re-entry, including interruption immediately after disable.
if ! exists "$ETC"; then mkdir -m 0755 "$ETC"; fi
[ "$(stat -c '%u:%g:%a' "$ETC")" = 0:0:755 ] || fail "unsicheres Konfigurationsverzeichnis"
if [ "$known" = no ]; then
    mkdir -m 0700 "$REC"
    mark format 1
    if [ "$legacy" = yes ]; then mark legacy yes; fi
    if ! exists "$FOUND"; then mark fresh yes; fi
fi
if [ "$was_active" = yes ]; then mark enabled yes; fi
quiesce
# Schritt 3
if ! exists "$GATE"; then
    (set -C; : > "$GATE")
fi
chmod 0644 "$GATE"
sync "$GATE" "$ETC"

put() {
    dest=$2
    mark "${dest##*/}.pending" "$(digest "$1")"
    staged=$(mktemp "${dest%/*}/.inventory.XXXXXXXX")
    install -o root -g root -m "$3" "$1" "$staged"
    sync "$staged"
    mv -fT "$staged" "$dest"
    sync "${dest%/*}"
    mv -fT "$REC/${dest##*/}.pending" "$REC/${dest##*/}.sha"
    sync "$REC"
}
# Retire the root-capable legacy binary and service before any further
# migration work. Even the cached old unit now invokes the guarded binary.
# The replacement unit requires A, including while A is not installed yet.
retired=no
if [ "$legacy" = yes ] && exists "$UNITS/$MAIN-discover.service"; then
    put "$helper" "$BIN" 0755
    put "$work/$MAIN-discover.service" "$UNITS/$MAIN-discover.service" 0644
    systemctl daemon-reload
    retired=yes
fi
# Schritt 4
for dir in /usr/local/bin /usr/local/lib /usr/local/share /usr/local/share/doc "$DOC" "$LIB" "$DROP" /etc/sysusers.d; do
    if ! exists "$dir"; then mkdir -m 0755 "$dir"; fi
done
if [ "$list_phase" != ready ]; then remove_list; fi
for account_name in "$MAIN" "$DISC" "$READ" "$DREAD"; do mark "$account_name.create" pending; done
if [ "$list" = yes ]; then
    mark list managed
    mark "$DOCKER.create" pending
fi
sysusers() {
    if [ "$list" = yes ]; then
        cp "$work/sysusers.d-inventory-collector.conf" "$work/accounts" || fail "Kontodatei nicht lesbar"
    else
        sed '/^u inventory-collector-containers /d' "$work/sysusers.d-inventory-collector.conf" > "$work/accounts"
    fi
    put "$work/accounts" "$SYS" 0644
    if ! systemd-sysusers "$SYS"; then return 1; fi
}
# Provision host identities first. A failed optional invocation must not
# obscure a failure while publishing the configuration.
if [ "$list" = yes ]; then
    list=no
    sysusers
    list=yes
fi
if ! (set -e; sysusers); then
    [ "$list" = yes ] || fail "Konten ließen sich nicht anlegen"
    say "Listenkonto nicht eingerichtet. Container bleiben unvollständig." >&2
    list=no
    sysusers
fi
account() {
    user_ok "$1" "$2" "$3" || fail "Konto $1 nicht bestätigt"
    mark "$1.uid" "$user_id"
    mark "$2.gid" "$group_id"
    clear_file "$REC/$1.create" 0
    clear_file "$REC/$2.create" 0
}
account "$MAIN" "$MAIN" "Inventory collector"
account "$DISC" "$READ" "Inventory discovery"
uid=$user_id gid=$group_id
if [ "$list" = yes ]; then
    account "$DOCKER" "$DREAD" "Inventory container list"
else
    mark "$DREAD.gid" "$(getent group "$DREAD" | cut -d: -f3)"
    clear_file "$REC/$DREAD.create" 0
fi
printf '%s\n' "$uid" > "$work/uid"
put "$work/uid" "$ETC/discovery.uid" 0644
# Schritt 5
source_tree() {
    root=$LIB/$1
    if exists "$REC/$1.removing"; then fail "Entfernung der Quelle offen"; fi
    if exists "$REC/$1.identity"; then check_source "$1"; return 0; fi
    if ! exists "$root"; then mark "$1" managed; fi
    recorded "$1" managed || fail "fremde Quelle"
    for dir in "$root" "$root/systemd" "$root/systemd/incoming"; do
        if ! exists "$dir"; then mkdir -m 0755 "$dir"; fi
        trusted "$dir" || fail "unsichere Quelle"
        [ "$(stat -c '%u:%g:%a' "$dir")" = 0:0:755 ] || fail "unsichere Quelle"
    done
    if [ "$1" = empty-containers-run ] && ! exists "$root/docker.sock"; then
        (umask 022; set -C; : > "$root/docker.sock")
    fi
    check_source "$1"
    mark "$1.identity" "${shape:?}"
}
source_tree empty-run
if [ "$list" = yes ]; then
    source_tree empty-containers-run
    sh "$work/$CHECK" --check-containers-source
elif [ "$list_owned" = yes ]; then
    if exists "$LIB/empty-containers-run"; then sh "$work/$CHECK" --check-containers-source; fi
    remove_list
fi
# Schritt 6
if ! exists "$FOUND"; then
    recorded fresh yes || fail "bisherige Ausgabe fehlt"
    mkdir -m 0750 "$FOUND"
fi
# Altbestand ohne Salz: ausschließlich die unveränderten 32 Bytes aus
# einer geschützten Sicherung dieses Hosts als einzelne reguläre Datei
# (0600, vor Übergabe root:root, danach inventory-discovery:inventory-discovery-read)
# wiederherstellen und die Einrichtung wiederholen. Keine neue Zufallsdatei,
# keine Marke löschen, keinen Auslöser von Hand aktivieren.
migration() {
    "$helper" setup "$1" "$uid" "$gid" || fail "Ausgabe, Besitz oder Salz nicht bestätigt. Falls das Salz fehlt, nur das ursprüngliche Salz aus der Sicherung dieses Servers wiederherstellen und Einrichtung wiederholen."
}
migration prepare
clear_file "$REC/fresh" 0
# Schritt 7
migration salt
# Schritt 8
migration directory
# Schritt 9
for dir in "$STATE" "$LOG"; do
    if ! exists "$dir"; then install -d -o "$MAIN" -g "$MAIN" -m 0750 "$dir"; fi
done
if ! exists "$ETC/config.json"; then
    printf '{\n  "platform_url": "%s",\n  "token_file": "%s/token",\n  "host_label": "%s"\n}\n' \
        "$platform" "$ETC" "${label:-server}" > "$work/config.json"
    install -o root -g root -m 0644 "$work/config.json" "$ETC/config.json"
fi
"$helper" setup config "$collect" "$names" || fail "Konfiguration nicht gespeichert"
if [ "$retired" = no ]; then put "$helper" "$BIN" 0755; fi
for file in LICENSE NOTICE; do put "$work/$file" "$DOC/$file" 0644; done
put "$work/$CHECK" "$LIB/$CHECK" 0644
for unit in $HOST_UNITS; do
    if [ "$retired" = yes ] && [ "$unit" = "$MAIN-discover.service" ]; then continue; fi
    put "$work/$unit" "$UNITS/$unit" 0644
done
if [ "$list" = yes ]; then
    put "$work/inventory-container-list-linux-$arch" "$LIST" 0755
    for unit in $LIST_UNITS; do put "$work/$unit" "$UNITS/$unit" 0644; done
fi
mark version "$VERSION"
clear_file "$REC/legacy" 0

# --- 4. Kennung: Einmal-Code einlösen und sofort ablegen ------------------------------------
token='' via_key=no
if [ -s "$ETC/token" ]; then
  key="" code=""
elif [ -n "$code" ]; then
  # Liegt schon eine Kennung da (zum Beispiel ein zweiter Aufruf desselben Befehls nach einem
  # Abbruch), führt Collector aktualisieren weiter; ein neuer Code sperrte sie.
  refused="der Einmal-Code wurde nicht angenommen (abgelaufen, schon benutzt oder für einen anderen Host); in der Plattform einen neuen erzeugen"
  # Über die Standardeingabe von curl, nicht als Argument: printf ist ein Teil der Shell.
  token=$(printf '{"code":"%s","host":"%s"}' "$code" "$host" \
    | curl -q --proto '=https' --tlsv1.2 --fail --silent --max-redirs 0 --connect-timeout 20 \
      --max-time 60 --header 'content-type: application/json' --data-binary @- \
      "$platform/v1/enrollments") \
    || fail "$refused"
  code=''
elif [ -n "$key" ]; then
  # Der Schlüssel gegen eine Kennung für einen neuen Host des Systems, benannt nach $label;
  # ein Name, den es beim Kunden schon gibt, bekommt eine Nummer. Über die Standardeingabe von
  # curl, nicht als Argument. Viele Server zugleich: Antwortet die Plattform 429 oder 503,
  # wiederholt curl nach ihrer Wartezeit (Retry-After).
  token=$(printf '{"key":"%s","label":"%s"}' "$key" "$label" \
    | curl -q --proto '=https' --tlsv1.2 --fail --silent --max-redirs 0 --connect-timeout 20 \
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
  printf '%s\n' "$token" > "$work/token.new"
  # Prüfwert der Einrichtung: acht Zeichen aus der Kennung, die nur dieser Server und die
  # Plattform kennen; bei einer Einrichtung über einen Einrichtungslink auf dessen Seite
  # einzutragen. SHA-256 über ein festes Präfix und die SHA-256 der Kennung.
  sum=$(printf '%s' "$token" | sha256sum | cut -d ' ' -f 1)
  sum=$(printf 'secmon-check-value:%s' "$sum" | sha256sum | cut -c 1-8 | tr 'abcdef' 'ABCDEF')
  check_value="$(printf '%s' "$sum" | cut -c 1-4)-$(printf '%s' "$sum" | cut -c 5-8)"
  sum=''
  token=''
  chown inventory-collector:inventory-collector "$work/token.new"
  chmod 0600 "$work/token.new"
  install -o inventory-collector -g inventory-collector -m 0600 "$work/token.new" "$ETC/token"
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
put "$work/hosts" "$ETC/hosts" 0644
put "$work/network.conf" "$DROP/network.conf" 0644
# Schritt 10
systemctl daemon-reload
if ! systemctl start "$MAIN-discover-check.service"; then
    say "Suche gesperrt. Kein automatischer Versand. Nur ein separat gestartetes run als inventory-collector kann direkte Hostdaten mit unvollständiger Suche melden." >&2
    fail "Startprüfung A fehlgeschlagen. Dienstprotokoll und Drop-ins der Suche prüfen, Ursache beheben und Einrichtung wiederholen."
fi
"$BIN" check-config > "$work/check-config.txt" 2>&1 || fail "Konfiguration prüfen"
migration verify
# Schritt 11
unlink "$GATE"
sync "$ETC"
# Schritt 12
if [ "$list" = yes ]; then
    if ! systemctl enable --now "$DOCKER.timer" || ! systemctl start "$DOCKER.service"; then
        say "Containerliste unvollständig. Listendienst prüfen." >&2
    fi
fi
if ! systemctl start "$MAIN-discover.service"; then
    say "Suche gesperrt oder fehlgeschlagen. Der Versand meldet die Lücke. Dienstprotokoll prüfen." >&2
fi
# --- 7. Probelauf: in derselben Sandbox wie der Dienst; zeigt, was gesendet würde -----------
# Eine einmalige Einheit mit dem Benutzer und den eingebundenen Dateien des Dienstes, ohne
# Netz: Sie sieht genau, was der Dienst sieht. systemd-run wartet, bis sie fertig ist (ohne
# --wait und --pipe, die einen D-Bus brauchen).
binds=$(systemctl show --property BindReadOnlyPaths --value inventory-collector.service)
systemd-run --quiet --collect --property Type=oneshot \
  --property User=inventory-collector --property Group=inventory-collector \
  --property SupplementaryGroups=inventory-discovery-read \
  --property TemporaryFileSystem=/:ro --property "BindReadOnlyPaths=$binds" \
  --property MountAPIVFS=yes --property ProtectProc=invisible --property ProcSubset=pid \
  --property PrivateNetwork=yes --property NoNewPrivileges=yes \
  --property "StandardOutput=file:$work/preview.json" \
  --property "StandardError=file:$work/preview.log" \
  "$BIN" print --pretty \
  || fail "der Probelauf ist gescheitert"
install -o root -g root -m 0600 "$work/preview.json" "$ETC/preview.json"
say "Probelauf ($("$BIN" version)):"
say "Vollständig, was gesendet würde: $ETC/preview.json"
# Ab 0.5.0 startet der Collector kein anderes Programm; ein Abschnitt "syft" bleibt gültig.
# Ob es Verzeichnisse dafür gibt, sagt check-config (Zeile notice:), nicht ein Wort in der Datei.
if grep -q '^notice: syft is no longer run' "$work/check-config.txt"; then
  say "Hinweis: Syft wird seit 0.5.0 nicht mehr ausgeführt. Die Verzeichnisse aus dem Abschnitt \"syft\" in $ETC/config.json meldet der Collector als nicht unterstützt (unsupported); die Plattform behält, was Syft zuletzt gemeldet hat, und zeigt den Host als Bitte prüfen. Der Abschnitt kann bleiben."
fi

# --- 8. Senden erst nach Bestätigung ---------------------------------------------------------
send=$yes
if [ "$was_active" = yes ]; then send=yes; fi
if [ "$send" = no ] && tty_ok; then
  printf 'Jetzt senden und den täglichen Lauf einschalten? [j/N] ' > /dev/tty
  IFS= read -r answer < /dev/tty || answer=''
  case "$answer" in j | J | ja | Ja | y | Y | yes) send=yes ;; esac
fi
if [ "$send" = no ]; then
  say "Nichts gesendet. Später einschalten mit:"
  say "  sudo systemctl enable --now inventory-collector.timer inventory-collector-changed.path && sudo systemctl start inventory-collector.service"
  show_check_value
  exit 0
fi
mark enabled yes
systemctl enable --now inventory-collector.timer inventory-collector-changed.path
# Schritt 13
# Anchor the result after quiescence. Never repeat a request to diagnose
# it or quote a journal entry. No usable cursor means a generic failure.
cursor=$(journalctl -b --show-cursor -n 1 --no-pager 2>/dev/null | tail -n 1)
if ! systemctl start "$MAIN.service"; then
    case "$cursor" in
        '-- cursor: '?*)
            if journalctl --sync && journalctl -b --no-pager --after-cursor="${cursor#-- cursor: }" \
                -o cat _SYSTEMD_UNIT="$MAIN.service" | grep -Eq '^\{.*"status":40[13],"result":"unauthorized"\}$'; then
                fail "Die Kennung des Servers gilt nicht mehr."
            fi ;;
    esac
    fail "Erster Versand fehlgeschlagen. Dienst prüfen."
fi
say "Der tägliche Lauf und die Auslöser sind aktiv."
show_check_value
