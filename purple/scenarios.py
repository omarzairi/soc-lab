"""Chargement et validation des scénarios d'attaque (purple/scenarios/*.yml).

Format d'un scénario :
  id, name, description      identifiant (S1…), nom, explication
  techniques                 techniques ATT&CK jouées (T1046…)
  requires_lot               (facultatif) lot qui doit être actif (deception…)
  containment                (facultatif) mode de soc-responder pendant le scénario
  steps / cleanup            [{on: kali|target|controller, run: commande, timeout: s}]
  expected                   [{name, source, search, min_count, technique (facultatif)}]
  wait_s                     attente maximale des détections (défaut 180 s)
  atomic                     (facultatif) test Atomic Red Team d'origine (GUID)
La validation est une barrière de SÉCURITÉ : toute adresse IPv4 citée dans
une commande doit appartenir au réseau surveillé, et l'inondation illimitée
est interdite (cahier § 4.7 : aucune attaque hors du laboratoire).
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

import yaml

MONITORED = ipaddress.ip_network("192.168.10.0/24")
HOSTS = {"kali", "target", "controller"}
SOURCES = {"suricata", "zeek", "wazuh", "splunk", "cowrie", "soar"}
IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _normalize(scenario: dict) -> dict:
    """PyYAML suit YAML 1.1, où la clé « on » est lue comme le booléen True :
    on la remet sous son nom pour chaque étape."""
    for key in ("steps", "cleanup"):
        for step in scenario.get(key, []):
            if True in step:
                step["on"] = step.pop(True)
    return scenario


def load_all(directory: Path) -> list[dict]:
    return [
        _normalize(yaml.safe_load(p.read_text(encoding="utf-8")))
        for p in sorted(Path(directory).glob("*.yml"))
    ]


def validate(scenario: dict) -> list[str]:
    """Liste des erreurs (vide = scénario valide et sans danger)."""
    errors = []
    sid = scenario.get("id", "?")
    for key in ("id", "name", "techniques", "steps", "expected"):
        if key not in scenario:
            errors.append(f"{sid} : champ obligatoire « {key} » absent")
    for step in scenario.get("steps", []) + scenario.get("cleanup", []):
        if step.get("on") not in HOSTS:
            errors.append(
                f"{sid} : machine inconnue « {step.get('on')} » (kali, target ou controller)"
            )
        command = step.get("run", "")
        for address in IPV4.findall(command):
            try:
                outside = ipaddress.ip_address(address) not in MONITORED
            except ValueError:
                outside = True
            if outside:
                errors.append(f"{sid} : cible {address} hors du réseau surveillé {MONITORED}")
        if "--flood" in command:
            errors.append(f"{sid} : inondation illimitée (--flood) interdite, utiliser -c et -i")
    for expected in scenario.get("expected", []):
        if expected.get("source") not in SOURCES:
            errors.append(f"{sid} : source de détection inconnue « {expected.get('source')} »")
        if not expected.get("search"):
            errors.append(f"{sid} : détection « {expected.get('name')} » sans recherche")
    return errors
