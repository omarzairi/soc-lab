#!/usr/bin/env bash
# =============================================================================
# Tests de régression Suricata (contrat § 15) : code de sortie 0 = succès.
#   1. « suricata -T » : la configuration et detections/suricata/local.rules
#      se chargent sans erreur (-T rend toute règle invalide fatale) ;
#   2. rejeu de chaque pcap de detections/tests/pcaps/ et comparaison EXACTE
#      des SID obtenus avec expected.yml (ratés et faux positifs).
#
# Installation sur un poste ou un runner GitHub Actions ubuntu-24.04 :
#   sudo add-apt-repository -y ppa:oisf/suricata-8.0
#   sudo apt-get update
#   sudo apt-get install -y suricata
#   python3 -m pip install jinja2 pyyaml   # facultatif : teste aussi la
#                                          # configuration du rôle Ansible
#
# Usage : detections/tests/suricata/run.sh
# Variables facultatives :
#   SURICATA       binaire à utiliser (défaut : suricata)
#   SURICATA_CONF  configuration de base (défaut : /etc/suricata/suricata.yaml,
#                  installée par le paquet)
# Aucun droit root n'est nécessaire : journaux et sockets restent dans un
# dossier temporaire.
# =============================================================================
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
rules="$repo/detections/suricata/local.rules"
pcaps="$repo/detections/tests/pcaps"
expected="$here/expected.yml"
checker="$repo/detections/tests/expected.py"
suricata="${SURICATA:-suricata}"
conf="${SURICATA_CONF:-/etc/suricata/suricata.yaml}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Réglages imposés pour les tests, quelle que soit la configuration :
#   HOME_NET = réseau surveillé du laboratoire (les règles visent $HOME_NET) ;
#   pas de socket de commande (il exige /run/suricata, donc root) ;
#   pas de cache Hyperscan sur disque (/var/lib/suricata, donc root).
overrides=(
  --set "vars.address-groups.HOME_NET=[192.168.10.0/24]"
  --set "unix-command.enabled=no"
  --set "detect.sgh-mpm-caching=no"
)

echo "== Version de Suricata"
"$suricata" -V

# Configuration RÉELLE de la sonde (modèles du rôle Ansible rendus avec ses
# valeurs par défaut) si jinja2 et PyYAML sont présents ; sinon, celle du
# paquet (HOME_NET forcé ci-dessus).
if python3 "$here/render_role_config.py" "$repo/ansible/roles/suricata" "$work"; then
  conf="$work/suricata.yaml"
  overrides+=(--set "threshold-file=$work/threshold.config")
fi
echo "== Configuration testée : $conf"

echo "== suricata -T avec les règles locales"
"$suricata" -T -c "$conf" -S "$rules" -l "$work" "${overrides[@]}"

echo "== Rejeu des pcaps"
while read -r name; do
  out="$work/$name"
  mkdir -p "$out"
  # -k none : pas de vérification des sommes de contrôle (comme sur la sonde) ;
  # --runmode single : un seul fil d'exécution, résultat reproductible.
  if ! "$suricata" -c "$conf" -S "$rules" -r "$pcaps/$name" -l "$out" -k none \
       --runmode single "${overrides[@]}" >"$out/stdout.log" 2>&1; then
    echo "ERREUR : Suricata a échoué sur $name" >&2
    cat "$out/stdout.log" >&2
    exit 1
  fi
done < <(python3 "$checker" list "$expected")

python3 "$checker" check suricata "$expected" "$work"
