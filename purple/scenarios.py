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
# Seules cibles possibles : les VMs du réseau surveillé (Kali, cible, leurre).
# Pas la passerelle .1, pas de masque (/n), pas de plage (10-20).
ALLOWED_TARGETS = {"192.168.10.10", "192.168.10.20", "192.168.10.30"}
CIDR_OR_RANGE = re.compile(
    r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}(?!\d)|\d{1,3}\.\d{1,3}\.\d{1,3}-\d|\d{1,3}\.\d{1,3}-\d"
)
URL_HOST = re.compile(r"https?://([^/:\s'\"]+)")
MAX_STEP_TIMEOUT = 900


def _traffic_errors(sid: str, command: str) -> list[str]:
    """Trafic borné : pas d'inondation ni de boucle infinie."""
    errors = []
    if re.search(r"--(flood|faster|fast)\b", command):
        errors.append(f"{sid} : inondation (--flood/--faster) interdite")
    if re.search(r"while\s+(true|:)", command):
        errors.append(f"{sid} : boucle infinie interdite")
    if "hping3" in command:
        count = re.search(r"\s-c\s+(\d+)", command)
        if not count or int(count.group(1)) > 1000:
            errors.append(f"{sid} : hping3 exige -c (1000 paquets au plus)")
        interval = re.search(r"\s-i\s+u(\d+)", command)
        if interval and int(interval.group(1)) < 10000:
            errors.append(f"{sid} : hping3 -i u{interval.group(1)} trop rapide (10 ms au moins)")
    rate = re.search(r"--min-rate[=\s]+(\d+)", command)
    if rate and int(rate.group(1)) > 1000:
        errors.append(f"{sid} : nmap --min-rate {rate.group(1)} trop élevé (1000 au plus)")
    return errors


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
        if CIDR_OR_RANGE.search(command):
            errors.append(f"{sid} : masque ou plage d'adresses interdits ({command[:40]}…)")
        for address in IPV4.findall(command):
            if address not in ALLOWED_TARGETS:
                errors.append(
                    f"{sid} : cible {address} hors des VMs du réseau surveillé {MONITORED}"
                )
        for host in URL_HOST.findall(command):
            if host not in ALLOWED_TARGETS:
                errors.append(f"{sid} : URL vers {host} interdite (VMs du laboratoire seulement)")
        errors += _traffic_errors(sid, command)
        if int(step.get("timeout", 300)) > MAX_STEP_TIMEOUT:
            errors.append(f"{sid} : délai d'étape supérieur à {MAX_STEP_TIMEOUT} s")
    for expected in scenario.get("expected", []):
        if expected.get("source") not in SOURCES:
            errors.append(f"{sid} : source de détection inconnue « {expected.get('source')} »")
        if not expected.get("search"):
            errors.append(f"{sid} : détection « {expected.get('name')} » sans recherche")
    return errors
