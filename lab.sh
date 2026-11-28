#!/usr/bin/env bash
# =============================================================================
# lab.sh : interface en ligne de commande du laboratoire (hôte Linux)
# =============================================================================
# Mêmes commandes que lab.cmd / lab.ps1 sous Windows.
# =============================================================================
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/host/store.sh
source "$REPO_ROOT/scripts/host/store.sh"
# shellcheck source=scripts/host/lab-core.sh
source "$REPO_ROOT/scripts/host/lab-core.sh"

usage() {
  cat <<'EOF'
Utilisation : lab <commande> [options]

Préparation :
  init                   vérifie l'hôte, crée la clé SSH du laboratoire
  store fetch            télécharge les artefacts manquants et les vérifie
  store verify           vérifie la présence et l'intégrité de chaque artefact
  store export <dossier> copie le magasin vers un dossier (clé USB, partage)
  store import <dossier> importe un magasin copié depuis un autre PC

Machines virtuelles :
  up [--profile lite|standard|full] [--only vm1,vm2]
  halt | status | destroy
  ssh <vm>               shell sur une VM (tant que le NAT est actif)
  snapshot <nom> | restore <nom>

Ansible (exécuté sur le contrôleur, par le réseau d'administration) :
  provision [--tags lot,...]   (re)configure tout ou partie du laboratoire
  verify [isolation|<lot>]     vérifications automatiques (preuve d'isolement)
  isolate | connect            coupe / rétablit le NAT de toutes les VMs
  run <playbook> [options ansible-playbook]
  run --adhoc <motif> <commande>
  test                   lint + tests unitaires sur le contrôleur

Attaques et rapports (cahier § 4.7 : isolement vérifié + instantané d'abord) :
  attack <scénario...|all> [--containment enabled|dry-run]
  report                 régénère le registre des tests et la couche ATT&CK

Accès :
  creds                  adresses et identifiants des interfaces web

Options : --artifacts <fichier.tsv>  (par défaut config/artifacts.tsv)
EOF
}

# Analyse des options communes ; le reste est positionnel.
ARTIFACTS="$REPO_ROOT/config/artifacts.tsv"
SIZE_PROFILE=""; ONLY=""; TAGS=""; CONTAINMENT=""
args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --artifacts) ARTIFACTS="$2"; shift 2 ;;
    --profile) SIZE_PROFILE="$2"; shift 2 ;;
    --only) ONLY="$2"; shift 2 ;;
    --tags) TAGS="$2"; shift 2 ;;
    --containment) CONTAINMENT="$2"; shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
set -- "${args[@]+"${args[@]}"}"

command="${1:-}"; shift || true
case "$command" in
  init) lab_init "$REPO_ROOT" && echo "Laboratoire initialisé. Étape suivante : lab store fetch, puis lab up." ;;
  store)
    store="$(lab_store_root)"
    case "${1:-}" in
      fetch) echo "Magasin : $store"; lab_store_fetch "$store" "$ARTIFACTS" ;;
      verify)
        echo "Magasin : $store"
        if lab_store_verify "$store" "$ARTIFACTS"; then echo 'Magasin complet et intact.'
        else echo 'Magasin incomplet : lancez « lab store fetch ».'; exit 1; fi ;;
      export) [[ -n "${2:-}" ]] || { usage; exit 2; }; lab_store_export "$store" "$2" "$ARTIFACTS" ;;
      import) [[ -n "${2:-}" ]] || { usage; exit 2; }; lab_store_import "$2" "$store" "$ARTIFACTS" ;;
      *) usage; exit 2 ;;
    esac ;;
  up) lab_up "$REPO_ROOT" "$SIZE_PROFILE" "$ONLY" "$ARTIFACTS" ;;
  halt) lab_vagrant "$REPO_ROOT" halt ;;
  status) lab_vagrant "$REPO_ROOT" status ;;
  # Le contrôleur recréé aura une nouvelle clé d'hôte SSH.
  destroy) lab_vagrant "$REPO_ROOT" destroy --force && rm -f "$REPO_ROOT/.lab/ssh/known_hosts" ;;
  ssh) [[ -n "${1:-}" ]] || { usage; exit 2; }; lab_vagrant "$REPO_ROOT" ssh "$@" ;;
  snapshot) [[ -n "${1:-}" ]] || { usage; exit 2; }; lab_vagrant "$REPO_ROOT" snapshot save "$1" ;;
  restore) [[ -n "${1:-}" ]] || { usage; exit 2; }; lab_vagrant "$REPO_ROOT" snapshot restore "$1" --no-provision ;;
  run) [[ -n "${1:-}" ]] || { usage; exit 2; }; lab_remote "$REPO_ROOT" "$@" ;;
  test) lab_remote "$REPO_ROOT" --test ;;
  provision) lab_remote "$REPO_ROOT" site.yml ${TAGS:+--tags "$TAGS"} ;;
  verify) if [[ -n "${1:-}" ]]; then lab_remote "$REPO_ROOT" "verify/$1.yml"; else lab_remote "$REPO_ROOT" verify.yml; fi ;;
  isolate) lab_remote "$REPO_ROOT" isolate.yml ;;
  connect) lab_remote "$REPO_ROOT" connect.yml ;;
  attack) [[ -n "${1:-}" ]] || { usage; exit 2; }
    lab_attack "$REPO_ROOT" "$@" ${CONTAINMENT:+--containment "$CONTAINMENT"} ;;
  report) lab_remote "$REPO_ROOT" --report ;;
  creds) lab_creds "$REPO_ROOT" ;;
  "") usage ;;
  *) usage; exit 2 ;;
esac
