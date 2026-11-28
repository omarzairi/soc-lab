#!/usr/bin/env bash
# =============================================================================
# Tests de régression Zeek (contrat § 15) : code de sortie 0 = succès.
#   1. analyse syntaxique des scripts de detections/zeek/site/ (zeek -a) ;
#   2. analyse de chaque pcap de detections/tests/pcaps/ avec ces scripts et
#      comparaison EXACTE des notices SOCLab obtenues avec expected.yml
#      (ratés et faux positifs) ; toute erreur d'exécution d'un script
#      (reporter.log, niveau ERROR) fait aussi échouer le test.
#
# Installation sur un poste ou un runner GitHub Actions ubuntu-24.04 (dépôt
# officiel openSUSE Build Service, paquet « core » suffisant pour les tests) :
#   echo 'deb https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' \
#     | sudo tee /etc/apt/sources.list.d/zeek.list
#   curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key \
#     | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/zeek.gpg >/dev/null
#   sudo apt-get update
#   sudo apt-get install -y zeek-8.0-core
#
# Usage : detections/tests/zeek/run.sh
# Variable facultative : ZEEK (binaire ; défaut : zeek du PATH, sinon
# /opt/zeek/bin/zeek, emplacement du paquet).
# =============================================================================
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
site="$repo/detections/zeek/site"
pcaps="$repo/detections/tests/pcaps"
expected="$here/expected.yml"
checker="$repo/detections/tests/expected.py"

zeek="${ZEEK:-zeek}"
if ! command -v "$zeek" >/dev/null 2>&1 && [[ -x /opt/zeek/bin/zeek ]]; then
  zeek=/opt/zeek/bin/zeek
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Fichier Intel de test : même en-tête que celui créé par le rôle sur la sonde
# (aucun indicateur). Le chemin de production (/opt/zeek/share/zeek/site/lab/
# intel/misp.intel) est remplacé, ce qui évite d'écrire dans /opt.
printf '#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\n' >"$work/empty.intel"

# Script d'entrée des tests : journaux JSON (comme sur la sonde), scripts du
# laboratoire, puis fichier Intel de test.
cat >"$work/test.zeek" <<EOF
@load policy/tuning/json-logs
@load $site
redef Intel::read_files = { "$work/empty.intel" };
EOF

echo "== Version de Zeek"
"$zeek" --version

echo "== Analyse syntaxique des scripts"
"$zeek" -a "$work/test.zeek"

echo "== Analyse des pcaps"
while read -r name; do
  out="$work/$name"
  mkdir -p "$out"
  # -C : ignore les sommes de contrôle (comme sur la sonde) ;
  # exécution dans $out : Zeek écrit ses journaux dans le dossier courant.
  if ! (cd "$out" && "$zeek" -C -r "$pcaps/$name" "$work/test.zeek") >"$out/stdout.log" 2>&1; then
    echo "ERREUR : Zeek a échoué sur $name" >&2
    cat "$out/stdout.log" >&2
    exit 1
  fi
  if [[ -f "$out/reporter.log" ]] && grep -q 'Reporter::ERROR' "$out/reporter.log"; then
    echo "ERREUR : erreur d'exécution d'un script Zeek sur $name" >&2
    cat "$out/reporter.log" >&2
    exit 1
  fi
done < <(python3 "$checker" list "$expected")

python3 "$checker" check zeek "$expected" "$work"
