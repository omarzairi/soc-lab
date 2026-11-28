#!/usr/bin/env bash
# shellcheck disable=SC2034  # variables lues par les assertions évaluées (eval)
# =============================================================================
# Tests de « lab.sh init » et de la garde de « lab.sh up » (hôte Linux).
# Vagrant et VirtualBox sont remplacés par de petits scripts factices placés
# en tête du PATH : le test tourne partout (WSL, CI) sans hyperviseur.
# Lancement : bash scripts/host/test-init.sh
# =============================================================================
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
failures=0
assert() { if eval "$1"; then echo "PASS  $2"; else echo "FAIL  $2"; failures=$((failures + 1)); fi; }

work="$(mktemp -d)"
copy="$work/repo"; stubs="$work/bin"
mkdir -p "$copy" "$stubs"
cp -r "$repo/lab.sh" "$repo/scripts" "$repo/config" "$copy/"

# Faux « vagrant » : répond à --version et note tout autre appel.
cat > "$stubs/vagrant" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == --version ]]; then echo "Vagrant 2.4.9"; exit 0; fi
echo "\$*" >> "$work/vagrant-calls"
EOF
printf '#!/usr/bin/env bash\nexit 0\n' > "$stubs/VBoxManage"
chmod +x "$stubs/vagrant" "$stubs/VBoxManage"
export PATH="$stubs:$PATH"
export LAB_STORE="$work/store"
key="$copy/.lab/ssh/id_ed25519"

# (a) Premier init : réussit et crée la clé.
bash "$copy/lab.sh" init > /dev/null; rc=$?
assert '[[ $rc -eq 0 ]]' 'init réussit sur un hôte conforme'
assert '[[ -f "$key" ]]' 'init crée la clé SSH du laboratoire'
first=$(sha256sum "$key" 2>/dev/null | cut -d' ' -f1)

# (b) Second init : la clé est conservée.
bash "$copy/lab.sh" init > /dev/null; rc=$?
second=$(sha256sum "$key" 2>/dev/null | cut -d' ' -f1)
assert '[[ $rc -eq 0 && -n "$first" && "$first" == "$second" ]]' 'la clé SSH est conservée au second init'

# (c) Fournisseur détecté, droits de la clé.
assert '[[ "$(cat "$copy/.lab/provider" 2>/dev/null)" == virtualbox ]]' 'fournisseur détecté : virtualbox'
assert '[[ "$(stat -c %a "$key" 2>/dev/null)" == 600 ]]' 'la clé privée est en mode 600'
assert '[[ "$(stat -c %a "$copy/.lab/secrets" 2>/dev/null)" == 700 ]]' "les secrets sont réservés à l'utilisateur (700)"

# (d) up refuse un magasin incomplet, sans appeler Vagrant.
mkdir -p "$LAB_STORE"
out=$(bash "$copy/lab.sh" up --only controller 2>&1); rc=$?
assert '[[ $rc -ne 0 ]]' 'up échoue si le magasin est incomplet'
assert "[[ \"\$out\" == *\"magasin d'artefacts incomplet\"* ]]" 'up explique pourquoi (magasin incomplet)'
assert '[[ ! -f "$work/vagrant-calls" ]]' "up n'a pas appelé Vagrant"

# (e) up --only ne vérifie que les images utiles aux VMs demandées, pour
#     l'hyperviseur courant (ici virtualbox) : pas Kali, pas les paquets.
partial="$work/partial"; mkdir -p "$partial/boxes"
head -c 64 /dev/urandom > "$partial/boxes/uv.box"
uhash=$(sha256sum "$partial/boxes/uv.box" | cut -d' ' -f1)
{
  printf 'key\tkind\tname\tversion\tprovider\trelpath\talgo\tchecksum\turl\n'
  printf 'ubuntu-virtualbox\tbox\tlab/ubuntu-24.04\t1\tvirtualbox\tboxes/uv.box\tsha256\t%s\thttps://example.invalid/uv\n' "$uhash"
  printf 'ubuntu-vmware\tbox\tlab/ubuntu-24.04\t1\tvmware_desktop\tboxes/u.box\tsha256\t00\thttps://example.invalid/u\n'
  printf 'kali-virtualbox\tbox\tlab/kali-rolling\t1\tvirtualbox\tboxes/k.box\tsha256\t00\thttps://example.invalid/k\n'
  printf 'splunk-enterprise\tpackage\tsplunk\t1\t-\tpackages/s.deb\tsha512\t00\thttps://example.invalid/s\n'
} > "$partial/artifacts.tsv"
export LAB_STORE="$partial"
out=$(bash "$copy/lab.sh" up --only controller --artifacts "$partial/artifacts.tsv" 2>&1)
assert "[[ \"\$out\" != *\"magasin d'artefacts incomplet\"* && -f \"$work/vagrant-calls\" ]]" 'up --only controller ignore Kali, VMware et les paquets'
out=$(bash "$copy/lab.sh" up --only kali --artifacts "$partial/artifacts.tsv" 2>&1)
assert "[[ \"\$out\" == *\"magasin d'artefacts incomplet\"* ]]" "up --only kali exige l'image Kali"

rm -rf "$work"
if [[ $failures -gt 0 ]]; then echo "$failures test(s) en échec"; exit 1; fi
echo 'Tous les tests passent'
