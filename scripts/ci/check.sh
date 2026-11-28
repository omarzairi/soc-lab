#!/usr/bin/env bash
# =============================================================================
# check.sh : contrôles qualité du dépôt.
# Même script sur le contrôleur (« lab test ») et en intégration continue.
# S'arrête au premier contrôle en échec.
# =============================================================================
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export ANSIBLE_CONFIG="${ANSIBLE_CONFIG:-$PWD/ansible/ansible.cfg}"

step() { printf '\n== %s\n' "$1"; }

step "Fins de ligne";              bash scripts/ci/check-eol.sh
step "Encodage des scripts Windows"; bash scripts/ci/check-ps-encoding.sh
step "yamllint";                   yamllint .
step "ansible-lint";               ansible-lint
step "ruff";                       ruff check .
step "shellcheck";                 git ls-files -z '*.sh' 'scripts/controller/lab-run' | xargs -0 shellcheck
step "Tests des scripts hôte (Bash)"
bash scripts/host/test-store.sh
bash scripts/host/test-init.sh
bash scripts/host/test-attack.sh
if [[ -d tests ]]; then
  step "pytest";                   pytest -q
fi
printf '\nTous les contrôles passent.\n'
