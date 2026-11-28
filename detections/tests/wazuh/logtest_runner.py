"""Exécute des cas de test dans wazuh-logtest (à lancer SUR un manager Wazuh).

Parle directement au service logtest par sa socket Unix, avec le protocole
interne de Wazuh (celui qu'utilise l'API pour PUT /logtest) : un entier de
4 octets (petit-boutiste) donnant la taille, puis un message JSON. Une
« session » (jeton) est ouverte par cas, pour que les règles de fréquence
(brute force…) voient toute la séquence d'événements.

Utilisation : python3 logtest_runner.py cases.json
Bibliothèque standard uniquement (le Python embarqué de Wazuh suffit).
"""

from __future__ import annotations

import json
import socket
import struct
import sys

SOCKET = "/var/ossec/queue/sockets/logtest"


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("logtest a fermé la connexion")
        data += chunk
    return data


def call(command: str, parameters: dict) -> dict:
    message = {
        "version": 1,
        "origin": {"name": "lab-tests", "module": "lab"},
        "command": command,
        "parameters": parameters,
    }
    payload = json.dumps(message).encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.connect(SOCKET)
        sock.sendall(struct.pack("<I", len(payload)) + payload)
        size = struct.unpack("<I", _recv_exact(sock, 4))[0]
        return json.loads(_recv_exact(sock, size).decode("utf-8"))


def run_case(case: dict) -> tuple[bool, list[str]]:
    """Rejoue un cas ; renvoie (succès, règles obtenues dans l'ordre)."""
    logs = case.get("logs") or [case["log"]]
    token = None
    seen: list[str] = []
    for line in logs:
        parameters = {
            "event": line,
            "log_format": case.get("log_format", "syslog"),
            "location": case.get("location", "stdin"),
        }
        if token:
            parameters["token"] = token
        response = call("log_processing", parameters)
        data = response.get("data", {})
        token = data.get("token", token)
        rule = (data.get("output") or {}).get("rule") or {}
        if rule.get("id"):
            seen.append(str(rule["id"]))
    if token:
        call("remove_session", {"token": token})
    return str(case["expected_rule"]) in seen, seen


def main(path: str) -> int:
    with open(path, encoding="utf-8") as handle:
        cases = json.load(handle)
    failures = 0
    for case in cases:
        label = f"[{case.get('file', '?')}] {case['name']}"
        if case.get("skip"):
            print(f"IGNORÉ  {label} : {case['skip']}")
            continue
        ok, seen = run_case(case)
        if ok:
            print(f"OK      {label} → {case['expected_rule']}")
        else:
            failures += 1
            obtained = seen or "aucune règle"
            print(f"ÉCHEC   {label} : attendu {case['expected_rule']}, obtenu {obtained}")
    total = sum(1 for c in cases if not c.get("skip"))
    print(f"\n{total - failures}/{total} cas conformes")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
