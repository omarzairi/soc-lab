#!/usr/bin/env bash
# Vérifie les fins de ligne des fichiers suivis par Git.
#
# Pourquoi : les VMs Linux exécutent directement nos scripts, YAML, modèles
# Jinja et fichiers Python. Un seul CRLF (fin de ligne Windows) suffit à casser
# un script shell (« /bin/bash^M: bad interpreter »). Seuls les fichiers
# PowerShell/CMD, exécutés sur l'hôte Windows, ont le droit d'être en CRLF.
#
# Sortie : code 0 si tout est conforme, code 1 et la liste des fichiers fautifs sinon.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# `git ls-files --eol` affiche, pour chaque fichier :
#   i/<fin de ligne dans l'index>  w/<fin de ligne dans la copie de travail>  attr/...  <chemin>
bad=$(git ls-files --eol | awk '
  {
    index_eol = $1; worktree_eol = $2; path = $NF
    # Les scripts Windows sont autorisés en CRLF dans la copie de travail.
    windows_script = (path ~ /\.(ps1|psm1|cmd)$/)
    if (index_eol == "i/crlf" || index_eol == "i/mixed") { print path; next }
    if (!windows_script && (worktree_eol == "w/crlf" || worktree_eol == "w/mixed")) { print path }
  }')

if [[ -n "$bad" ]]; then
  echo "ERREUR : fichiers avec des fins de ligne CRLF interdites :" >&2
  echo "$bad" >&2
  exit 1
fi
echo "OK : fins de ligne conformes."
