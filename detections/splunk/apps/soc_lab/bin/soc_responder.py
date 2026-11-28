"""Action d'alerte Splunk « soc_responder » : envoie l'alerte à soc-responder.

Splunk lance ce script avec l'argument --execute et lui passe sur l'entrée
standard un JSON décrivant l'alerte (nom, identifiant, paramètres de
l'action dans « configuration », première ligne de résultat dans « result »).
Le script transmet au webhook de soc-responder le corps du webhook standard
de Splunk (contrat § 8.5), en HTTPS vérifié avec l'autorité du laboratoire.
Le jeton est lu dans un fichier (0600, utilisateur splunk) et envoyé dans
l'en-tête Authorization : ni dans l'URL, ni dans un paramètre de
configuration lisible par l'API REST de Splunk.
Bibliothèque standard uniquement : rien à installer dans le Python de Splunk.
"""

from __future__ import annotations

import json
import ssl
import sys
import urllib.request

# Champs transmis : jamais la clé de session Splunk ni l'URI du serveur.
FORWARDED_KEYS = ("search_name", "sid", "app", "owner", "results_link", "result")


def build_payload(splunk_input: dict) -> dict:
    """Corps envoyé à soc-responder, à partir de l'entrée fournie par Splunk."""
    return {key: splunk_input.get(key) for key in FORWARDED_KEYS}


def check_url(url: str) -> str:
    """Refuse toute adresse non chiffrée : l'en-tête porte un jeton secret."""
    if not url.startswith("https://"):
        raise ValueError(f"adresse du webhook non HTTPS refusée : {url!r}")
    return url


def send(payload: dict, url: str, ca_file: str, timeout: float, token_file: str) -> int:
    url = check_url(url)
    with open(token_file, encoding="utf-8") as handle:
        token = handle.read().strip()
    context = ssl.create_default_context(cafile=ca_file)
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    with urllib.request.urlopen(request, context=context, timeout=timeout) as response:
        return response.status


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] != "--execute":
        print("FATAL : action à lancer par Splunk avec --execute", file=sys.stderr)
        return 2
    splunk_input = json.loads(sys.stdin.read())
    config = splunk_input.get("configuration", {})
    try:
        status = send(
            build_payload(splunk_input),
            config.get("url", ""),
            config.get("ca_file", "/etc/lab/pki/ca.crt"),
            float(config.get("timeout", 10)),
            token_file=config.get("token_file", ""),
        )
    except Exception as exc:  # noqa: BLE001 - tout échec doit être journalisé par Splunk
        print(f"ERROR soc_responder : envoi impossible ({exc})", file=sys.stderr)
        return 3
    print(f"INFO soc_responder : alerte transmise (HTTP {status})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
