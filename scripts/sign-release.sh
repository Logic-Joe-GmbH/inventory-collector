#!/bin/sh
# Signs the release that release.json records: the text of its SHA256SUMS, and with it the
# install script and the programs that list names. Run by the person who holds the release
# key, on their own computer, never in a pipeline or a service. Works with a hardware key
# (ed25519-sk, touch and PIN as the key asks) and with a key in a file or in ssh-agent.
#
#   scripts/sign-release.sh -f KEY --dist DIRECTORY
#
#   -f KEY          what `ssh-keygen -Y sign -f` takes: the private key file, the handle file
#                   of a hardware key (id_ed25519_sk), or the public key of a key in ssh-agent
#   --dist DIR      required: a build of one's own on this computer (scripts/build.sh, then
#                   scripts/verify-build.sh); its SHA256SUMS must be the recorded one
#
# Before: read the changes since the last signed release; scripts/build.sh and
# scripts/verify-build.sh on this computer; the line of the key in release-keys/allowed_signers.
# After: check, commit release.json. The script writes the signature into release.json (field
# sha256sums_signature) and checks it with ssh-keygen -Y verify against
# release-keys/allowed_signers, as every server does. POSIX shell and ssh-keygen; no network.
set -eu

NAMESPACE=secmon-collector-release
PRINCIPAL=collector-release
KEY_LINE='^collector-release namespaces="secmon-collector-release" (ssh-ed25519|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]+={0,2}$'

fail() { printf 'Abbruch: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '7,12p' "$0" | sed 's/^# \{0,1\}//'; }

key='' dist=''
while [ $# -gt 0 ]; do
  case "$1" in
    -f | --dist) [ $# -ge 2 ] || fail "$1 braucht einen Wert" ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  case "$1" in
    -f) key=$2 ;;
    --dist) dist=$2 ;;
  esac
  shift 2
done
[ -n "$key" ] || { usage >&2; exit 2; }
# The signature says that the holder of the key built the release from the source themselves.
[ -n "$dist" ] \
  || fail "--dist fehlt: erst selbst nachbauen (scripts/build.sh, scripts/verify-build.sh), dann --dist dist; ohne eigenen Bau wird nicht signiert"

collector="$(cd "$(dirname "$0")/.." && pwd)"
record="$collector/release.json"
signers="$collector/release-keys/allowed_signers"
command -v ssh-keygen >/dev/null || fail "ssh-keygen fehlt (OpenSSH 8.2 oder neuer)"
[ -r "$record" ] || fail "$record fehlt: erst scripts/build.sh und scripts/record-release.sh"

# The published keys: at least one line, every line that is no comment of the one form.
grep -Eq "$KEY_LINE" "$signers" \
  || fail "$signers nennt noch keinen Schlüssel: erst die Zeile des Veröffentlichungsschlüssels eintragen (README, „Veröffentlichung“)"
if grep -Ev '^(#.*)?$' "$signers" | grep -Evq "$KEY_LINE"; then
  fail "$signers hat eine Zeile anderer Form; erlaubt sind Kommentare und Zeilen wie: collector-release namespaces=\"$NAMESPACE\" sk-ssh-ed25519@openssh.com AAAA..."
fi

# release.json as scripts/record-release.sh writes it; read strictly, nothing guessed.
version=$(sed -n 's/^  "version": "\([0-9A-Za-z.-]*\)",$/\1/p' "$record")
sums_json=$(sed -n 's/^  "sha256sums": "\(.*\)",\{0,1\}$/\1/p' "$record")
printf '%s\n' "$version" | grep -Eqx '[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,32})?' \
  || fail "$record nennt keine Version in der erwarteten Form"
printf '%s\n' "$sums_json" | grep -Eqx '([0-9a-f]{64}  [A-Za-z0-9._-]+\\n)+' \
  || fail "$record nennt SHA256SUMS nicht in der erwarteten Form (neu aufzeichnen: scripts/record-release.sh)"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT TERM
printf '%b' "$sums_json" > "$work/SHA256SUMS"
cmp -s "$dist/SHA256SUMS" "$work/SHA256SUMS" \
  || fail "$dist/SHA256SUMS ist nicht die aufgezeichnete Liste; nichts signiert"
echo "Der eigene Bau ($dist) ergibt genau die aufgezeichnete Liste."
sum=$( { sha256sum "$work/SHA256SUMS" 2>/dev/null || shasum -a 256 "$work/SHA256SUMS"; } | cut -d ' ' -f 1)

echo "Signiert wird SHA256SUMS der Version $version:"
sed 's/^/  /' "$work/SHA256SUMS"
echo "SHA-256 dieser Liste: $sum"
echo "(Derselbe Wert steht in der Ausgabe von scripts/check-release.sh beim Nachbau.)"

ssh-keygen -Y sign -f "$key" -n "$NAMESPACE" "$work/SHA256SUMS" \
  || fail "ssh-keygen hat nicht signiert; release.json ist unverändert"
# Only the armour of an OpenSSH signature goes into release.json.
if grep -Evq '^(-----BEGIN SSH SIGNATURE-----|-----END SSH SIGNATURE-----|[A-Za-z0-9+/=]+)$' "$work/SHA256SUMS.sig"; then
  fail "die Signatur hat nicht die Form einer OpenSSH-Signatur"
fi
good=$(ssh-keygen -Y verify -f "$signers" -I "$PRINCIPAL" -n "$NAMESPACE" \
  -s "$work/SHA256SUMS.sig" < "$work/SHA256SUMS") \
  || fail "die neue Signatur gilt nicht mit $signers (ist der Schlüssel dort eingetragen?); release.json ist unverändert"

signature_json=$(awk '{ printf "%s\\n", $0 }' "$work/SHA256SUMS.sig")
{
  printf '{\n'
  printf '  "version": "%s",\n' "$version"
  printf '  "sha256sums": "%s",\n' "$sums_json"
  printf '  "sha256sums_signature": "%s"\n' "$signature_json"
  printf '}\n'
} > "$work/release.json"
# The new record says the same as the old one, plus the signature.
[ "$(sed -n 's/^  "sha256sums": "\(.*\)",$/\1/p' "$work/release.json")" = "$sums_json" ] \
  || fail "release.json ließ sich nicht schreiben"
cp "$work/release.json" "$record.new"
mv -f "$record.new" "$record"

echo "$good"
echo "Signatur eingetragen: $record"
echo "Weiter: scripts/check-release.sh (nach scripts/build.sh), dann release.json einchecken."
