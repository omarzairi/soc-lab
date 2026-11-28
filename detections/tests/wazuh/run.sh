#!/usr/bin/env bash
# =============================================================================
# Rejoue les cas de test Wazuh (detections/tests/wazuh/cases/*.yml) dans
# wazuh-logtest, à l'intérieur du conteneur officiel du manager 4.14.11 :
# la CI vérifie ainsi nos règles avec exactement le moteur du laboratoire.
#   1. démarre le conteneur, y copie nos règles et décodeurs ;
#   2. vérifie la configuration (wazuh-analysisd -t) puis redémarre le moteur ;
#   3. envoie chaque cas au service logtest (même protocole que l'API Wazuh)
#      et compare la règle obtenue à la règle attendue.
# Prérequis : docker, python3 avec PyYAML. Sur le manager du laboratoire, le
# rôle wazuh_manager lance directement logtest_runner.py (sans conteneur).
# =============================================================================
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
image="wazuh/wazuh-manager:${WAZUH_VERSION:-4.14.11}"
name="lab-logtest-$$"
work="$(mktemp -d)"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

# Les cas sont en YAML (lisibles) ; le Python du conteneur n'a pas besoin de
# PyYAML : on les convertit en JSON ici.
python3 - "$here/cases" "$work/cases.json" <<'PY'
import json, pathlib, sys
import yaml
cases = []
for path in sorted(pathlib.Path(sys.argv[1]).glob("*.yml")):
    for case in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
        case["file"] = path.name
        cases.append(case)
pathlib.Path(sys.argv[2]).write_text(json.dumps(cases, ensure_ascii=False), encoding="utf-8")
print(f"{len(cases)} cas chargés")
PY

echo "== Démarrage du conteneur $image"
docker run -d --name "$name" "$image" >/dev/null
for _ in $(seq 1 60); do
  docker exec "$name" test -S /var/ossec/queue/sockets/logtest 2>/dev/null && break
  sleep 3
done

echo "== Installation des règles et décodeurs du laboratoire"
docker cp "$repo/detections/wazuh/rules/." "$name:/var/ossec/etc/rules/"
if compgen -G "$repo/detections/wazuh/decoders/*.xml" >/dev/null; then
  docker cp "$repo/detections/wazuh/decoders/." "$name:/var/ossec/etc/decoders/"
fi
docker exec "$name" sh -c 'chown -R wazuh:wazuh /var/ossec/etc/rules /var/ossec/etc/decoders'

echo "== Vérification de la configuration (wazuh-analysisd -t)"
docker exec "$name" /var/ossec/bin/wazuh-analysisd -t

echo "== Redémarrage du moteur avec nos règles"
docker exec "$name" /var/ossec/bin/wazuh-control restart >/dev/null
sleep 5
for _ in $(seq 1 40); do
  docker exec "$name" test -S /var/ossec/queue/sockets/logtest 2>/dev/null && break
  sleep 3
done

docker cp "$here/logtest_runner.py" "$name:/tmp/logtest_runner.py"
docker cp "$work/cases.json" "$name:/tmp/cases.json"
docker exec "$name" /var/ossec/framework/python/bin/python3 /tmp/logtest_runner.py /tmp/cases.json
