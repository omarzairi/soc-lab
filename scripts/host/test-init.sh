#!/usr/bin/env bash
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

# (d) up refuse un magasin incomplet, sans appeler Vagrant.
mkdir -p "$LAB_STORE"
out=$(bash "$copy/lab.sh" up --only controller 2>&1); rc=$?
assert '[[ $rc -ne 0 ]]' 'up échoue si le magasin est incomplet'
assert "[[ \"\$out\" == *\"magasin d'artefacts incomplet\"* ]]" 'up explique pourquoi (magasin incomplet)'
assert '[[ ! -f "$work/vagrant-calls" ]]' "up n'a pas appelé Vagrant"

rm -rf "$work"
if [[ $failures -gt 0 ]]; then echo "$failures test(s) en échec"; exit 1; fi
echo 'Tous les tests passent'
