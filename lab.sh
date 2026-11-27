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

usage() {
  cat <<'EOF'
Utilisation : lab <commande> [options]

Magasin d'artefacts (images Vagrant, paquets Splunk) :
  store fetch            télécharge les artefacts manquants et les vérifie
  store verify           vérifie la présence et l'intégrité de chaque artefact
  store export <dossier> copie le magasin vers un dossier (clé USB, partage)
  store import <dossier> importe un magasin copié depuis un autre PC

Option commune : --artifacts <fichier.tsv>  (par défaut config/artifacts.tsv)
EOF
}

# Extrait « --artifacts <chemin> » des arguments, s'il est présent.
ARTIFACTS="$REPO_ROOT/config/artifacts.tsv"
args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --artifacts) ARTIFACTS="$2"; shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
set -- "${args[@]+"${args[@]}"}"

command="${1:-}"; shift || true
case "$command" in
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
  "") usage ;;
  *) usage; exit 2 ;;
esac
