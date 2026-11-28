#!/usr/bin/env bash
# shellcheck disable=SC2034  # variables lues par les assertions évaluées (eval)
# =============================================================================
# Tests de l'enchaînement de sécurité de « lab.sh attack » (hôte Linux).
# Vagrant et SSH sont remplacés par des scripts factices placés en tête du
# PATH : chaque appel est noté, on vérifie l'ordre et le périmètre.
#   - le périmètre = les VMs RÉELLEMENT démarrées (vagrant status), pas la
#     dernière liste « lab up --only » ;
#   - isolement → instantané → preuve d'isolement → campagne (la preuve est
#     fraîche quand la campagne démarre) ;
#   - preuve en échec ou aucune VM démarrée = aucune attaque.
# Lancement : bash scripts/host/test-attack.sh
# =============================================================================
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
failures=0
assert() { if eval "$1"; then echo "PASS  $2"; else echo "FAIL  $2"; failures=$((failures + 1)); fi; }

work="$(mktemp -d)"
copy="$work/repo"; stubs="$work/bin"; calls="$work/calls"
mkdir -p "$copy/.lab" "$stubs"
cp -r "$repo/lab.sh" "$repo/scripts" "$repo/config" "$copy/"
echo virtualbox > "$copy/.lab/provider"

# Faux « vagrant » : « status --machine-readable » lit $work/running.
cat > "$stubs/vagrant" <<EOF
#!/usr/bin/env bash
echo "vagrant \$*" >> "$calls"
if [[ "\$1" == status ]]; then
  for vm in kali target decoy controller; do
    state=poweroff; grep -qx "\$vm" "$work/running" && state=running
    echo "1700000000,\$vm,state,\$state"
  done
fi
exit 0
EOF
# Faux « ssh » : note la commande lab-run ; verify/isolation.yml échoue si
# $work/verify-fails existe.
cat > "$stubs/ssh" <<EOF
#!/usr/bin/env bash
while [[ \$# -gt 0 && "\$1" != /opt/lab/bin/lab-run ]]; do shift; done
shift
echo "lab-run \$*" >> "$calls"
[[ "\$*" == verify/isolation.yml && -f "$work/verify-fails" ]] && exit 1
exit 0
EOF
chmod +x "$stubs/vagrant" "$stubs/ssh"
export PATH="$stubs:$PATH"
printf 'kali\ntarget\ncontroller\n' > "$work/running"
echo "decoy" > "$copy/.lab/active-vms"   # dernière liste « lab up --only » : obsolète

# (a) Ordre et périmètre.
bash "$copy/lab.sh" attack S1 > /dev/null 2>&1; rc=$?
sequence=$(grep -v '^vagrant status' "$calls" | tr '\n' ';')
expected="lab-run isolate.yml;vagrant snapshot save --force kali pre-attack;vagrant snapshot save --force target pre-attack;vagrant snapshot save --force controller pre-attack;lab-run verify/isolation.yml;lab-run --attack S1;"
assert '[[ $rc -eq 0 ]]' 'attack réussit quand tout est vérifié'
assert '[[ "$sequence" == "$expected" ]]' 'isolement → instantané des VMs démarrées → preuve → campagne'
assert '[[ "$(cat "$copy/.lab/active-vms")" == kali,target,controller ]]' 'périmètre = VMs réellement démarrées'
assert 'grep -q "\"vms\": \[\"kali\", \"target\", \"controller\"\]" "$copy/.lab/snapshots/pre-attack.json"' 'marqueur : liste JSON des VMs (contrat)'

# (b) Preuve en échec : pas de campagne.
: > "$calls"; touch "$work/verify-fails"
bash "$copy/lab.sh" attack S1 > /dev/null 2>&1; rc=$?
assert '[[ $rc -ne 0 ]]' 'attack échoue si la preuve échoue'
assert '! grep -q -- "--attack" "$calls"' 'aucune campagne sans preuve'
rm -f "$work/verify-fails"

# (c) Aucune VM démarrée : refus avant tout appel au contrôleur.
: > "$calls"; : > "$work/running"
bash "$copy/lab.sh" attack S1 > /dev/null 2>&1; rc=$?
assert '[[ $rc -ne 0 ]]' 'attack refuse sans VM démarrée'
assert '! grep -q "^lab-run" "$calls"' "aucun appel au contrôleur sans VM démarrée"

rm -rf "$work"
if (( failures )); then echo "$failures test(s) en échec"; exit 1; fi
echo "Tous les tests de lab attack passent."
