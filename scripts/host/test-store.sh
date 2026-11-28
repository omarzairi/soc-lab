#!/usr/bin/env bash
# shellcheck disable=SC2034  # variables lues par les assertions évaluées (eval)
# =============================================================================
# Tests de store.sh (magasin d'artefacts, hôte Linux).
# Lancement : bash scripts/host/test-store.sh   (Linux, WSL ou CI)
# Code de sortie : 0 si tous les tests passent, 1 sinon.
# =============================================================================
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/host/store.sh
source "$here/store.sh"

failures=0
assert() { if eval "$1"; then echo "PASS  $2"; else echo "FAIL  $2"; failures=$((failures + 1)); fi; }

# Magasin temporaire dont le chemin contient un ESPACE et un ACCENT.
root="$(mktemp -d)/lab store é"
mkdir -p "$root/boxes/fake/1.0.0"
box="$root/boxes/fake/1.0.0/vmware_desktop-amd64.box"
head -c 1024 /dev/urandom > "$box"
hash=$(sha256sum "$box" | cut -d' ' -f1)
tsv="$root/artifacts.tsv"
{
  printf '# commentaire : doit être ignoré\n'
  printf 'key\tkind\tname\tversion\tprovider\trelpath\talgo\tchecksum\turl\n'
  printf 'fake-vmware\tbox\tlab/fake\t1.0.0\tvmware_desktop\tboxes/fake/1.0.0/vmware_desktop-amd64.box\tsha256\t%s\thttps://example.invalid/fake.box\n' "$hash"
} > "$tsv"

# (a) Un artefact intact est accepté.
assert 'lab_store_verify "$root" "$tsv" >/dev/null' 'verify accepte un artefact intact'

# (b) Un artefact tronqué est signalé et nommé.
cp "$box" "$box.orig"; head -c 512 "$box.orig" > "$box"
out=$(lab_store_verify "$root" "$tsv"); rc=$?
assert '[[ $rc -ne 0 ]]' 'verify refuse un artefact tronqué'
assert '[[ "$out" == *"CORROMPU  fake-vmware"* ]]' "verify nomme l'artefact tronqué"
mv -f "$box.orig" "$box"

# (c) Le catalogue contient une URL file:// encodée.
lab_write_catalogs "$root" "$tsv" >/dev/null
catalog="$root/catalog/lab-fake.json"
assert '[[ -f "$catalog" ]]' 'catalogue écrit sous catalog/lab-fake.json'
url=$(grep -o '"url": "[^"]*"' "$catalog" | cut -d'"' -f4)
assert '[[ "$url" == file:///* && "$url" == *%20* && "$url" == *%C3%A9* ]]' 'URL file:/// encodée (espace, accent)'
assert 'grep -q "\"checksum\": \"$hash\"" "$catalog"' 'somme de contrôle dans le catalogue'
assert 'python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$catalog" 2>/dev/null || ! command -v python3 >/dev/null' 'catalogue JSON valide'

# (d) L'URL se décode exactement vers le vrai chemin.
# Chaque %XX devient \xXX, que printf %b retransforme en octet.
# shellcheck disable=SC2001  # remplacement avec groupe capturé : impossible avec ${var//…}
decoded=$(printf '%b' "$(sed 's/%\([0-9A-F][0-9A-F]\)/\\x\1/g' <<< "${url#file://}")")
assert '[[ "$decoded" == "$(realpath "$box")" ]]' 'URL -> chemin local identique'

# (e) Un artefact absent est signalé comme manquant.
rm -f "$box"
out=$(lab_store_verify "$root" "$tsv"); rc=$?
assert '[[ $rc -ne 0 && "$out" == *"MANQUANT  fake-vmware"* ]]' 'verify signale un artefact manquant'

rm -rf "$(dirname "$root")"
if [[ $failures -gt 0 ]]; then echo "$failures test(s) en échec"; exit 1; fi
echo 'Tous les tests passent'
