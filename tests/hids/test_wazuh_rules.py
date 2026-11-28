"""Cohérence des règles Wazuh, de leurs cas de test et du fragment ATT&CK."""

import csv
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
RULES = REPO / "detections" / "wazuh" / "rules"
CASES = REPO / "detections" / "tests" / "wazuh" / "cases"


def parse_rules(path: Path) -> list[ET.Element]:
    # Les fichiers de règles Wazuh ont plusieurs éléments racine <group> :
    # on les enveloppe pour les lire comme du XML standard.
    root = ET.fromstring(f"<root>{path.read_text(encoding='utf-8')}</root>")
    return root.findall(".//rule")


def all_rules() -> dict[str, ET.Element]:
    rules = {}
    for path in sorted(RULES.glob("*.xml")):
        for rule in parse_rules(path):
            assert rule.get("id") not in rules, f"identifiant en double : {rule.get('id')}"
            rules[rule.get("id")] = rule
    return rules


def all_cases() -> list[dict]:
    cases = []
    for path in sorted(CASES.glob("*.yml")):
        cases += yaml.safe_load(path.read_text(encoding="utf-8")) or []
    return cases


def test_rule_ids_in_local_range():
    for rule_id in all_rules():
        assert 100100 <= int(rule_id) <= 100199, rule_id


@pytest.mark.parametrize("rule_id", [str(i) for i in range(100100, 100114)])
def test_contract_rules_exist_with_mitre_and_level(rule_id):
    rule = all_rules()[rule_id]
    assert rule.find("mitre/id") is not None, f"{rule_id} sans technique ATT&CK"
    assert 3 <= int(rule.get("level")) <= 15
    assert rule.find("description").text.strip()


def test_every_rule_has_a_test_case():
    covered = {str(case["expected_rule"]) for case in all_cases()}
    missing = sorted(set(all_rules()) - covered)
    assert not missing, f"règles sans cas de test : {missing}"


def test_cases_are_well_formed():
    for case in all_cases():
        assert case.get("name")
        assert "expected_rule" in case
        assert case.get("skip") or case.get("log") or case.get("logs"), case["name"]


def test_tool_download_case_replays_the_x3_command_line():
    # Le cas 100112 sert de référence aux règles Wazuh et Sigma : ses
    # arguments EXECVE doivent être ceux que X3 exécute vraiment.
    import re
    import shlex

    from purple import scenarios

    case = next(c for c in all_cases() if c["expected_rule"] == 100112)
    x3 = next(s for s in scenarios.load_all(REPO / "purple" / "scenarios") if s["id"] == "X3")
    command = next(step["run"] for step in x3["steps"] if step["on"] == "target")
    assert re.findall(r' a\d+="([^"]*)"', case["log"]) == shlex.split(command)


def test_compromise_rule_remembers_the_brute_force_until_s4():
    # Campagne : S2 (brute force, 100100) puis S3 (web) puis S4 (connexion).
    # 100101 doit encore se souvenir de S2 quand S4 se connecte : sa fenêtre
    # couvre au moins les étapes de S3 (délais maximaux) et une attente de
    # détection.
    from purple import scenarios

    s3 = next(s for s in scenarios.load_all(REPO / "purple" / "scenarios") if s["id"] == "S3")
    s3_max = sum(int(step.get("timeout", 300)) for step in s3["steps"]) + int(s3.get("wait_s", 180))
    assert int(all_rules()["100101"].get("timeframe")) >= s3_max


def test_attack_fragment_matches_rule_mitre_ids():
    rows = []
    for name in ("wazuh.csv", "deception.csv"):
        path = REPO / "detections" / "attack" / name
        if path.exists():
            rows += [
                r for r in csv.DictReader(path.open(encoding="utf-8")) if r["source"] == "wazuh"
            ]
    by_id = {r["detection_id"]: r["technique_id"] for r in rows}
    for rule_id, rule in all_rules().items():
        assert by_id.get(rule_id) == rule.find("mitre/id").text, rule_id


# --- réponse active : seul lab-block reste appelable -----------------------------


def test_only_lab_block_and_restart_scripts_survive_on_agents():
    import re

    role = REPO / "ansible" / "roles" / "wazuh_agent"
    defaults = yaml.safe_load((role / "defaults" / "main.yml").read_text(encoding="utf-8"))
    assert defaults["wazuh_agent_ar_keep"] == ["lab-block", "restart-wazuh", "restart.sh"]
    tasks = (role / "tasks" / "main.yml").read_text(encoding="utf-8")
    assert "wazuh_active_response" in tasks and "'firewall-drop'" in tasks
    # Même construction que la tâche : chemin terminé par un nom conservé.
    keep = re.compile("/(" + "|".join(map(re.escape, defaults["wazuh_agent_ar_keep"])) + ")$")
    stock = ["firewall-drop", "disable-account", "host-deny", "route-null", "kaspersky.py"]
    assert not [name for name in stock if keep.search("/var/ossec/active-response/bin/" + name)]
    assert keep.search("/var/ossec/active-response/bin/lab-block")
