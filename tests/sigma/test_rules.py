"""Règles Sigma du laboratoire face aux événements réels (sans pySigma).

Wazuh regroupe les enregistrements d'un même événement d'audit (SYSCALL,
EXECVE, CWD, PATH…) en UNE ligne et ne garde dans audit.type que le type du
PREMIER enregistrement. Une règle Sigma qui filtre sur un autre type ne
correspond donc jamais, quelle que soit la qualité du reste de la règle.
"""

import re
import shlex
from pathlib import Path

import yaml

from purple import scenarios

REPO = Path(__file__).resolve().parents[2]
RULES = REPO / "detections" / "sigma" / "rules"
CASES = REPO / "detections" / "tests" / "wazuh" / "cases"


def auditd_rules() -> dict[str, dict]:
    rules = {}
    for path in sorted(RULES.glob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        if rule["logsource"].get("service") == "auditd":
            rules[path.stem] = rule
    return rules


def selectors(rule: dict) -> list[tuple[str, list]]:
    """(champ|modificateurs, valeurs) de chaque sélection, listes de cartes comprises."""
    found = []
    for name, block in rule["detection"].items():
        if name == "condition":
            continue
        for mapping in block if isinstance(block, list) else [block]:
            for field, value in mapping.items():
                found.append((field, value if isinstance(value, list) else [value]))
    return found


def decoded_audit_types() -> set[str]:
    """audit.type tel que Wazuh le décode : type du premier enregistrement des
    événements d'audit rejoués par wazuh-logtest."""
    types = set()
    for path in sorted(CASES.glob("*.yml")):
        for case in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
            if case.get("log_format") == "audit":
                for line in case.get("logs") or [case["log"]]:
                    types.add(re.match(r"type=(\w+) ", line).group(1))
    return types


def test_auditd_rules_filter_on_the_record_type_wazuh_keeps():
    decoded = decoded_audit_types()
    assert decoded == {"SYSCALL"}
    for stem, rule in auditd_rules().items():
        types = {str(v) for field, values in selectors(rule) if field == "type" for v in values}
        assert types <= decoded, f"{stem} : type {types - decoded} jamais présent dans audit.type"


def test_tool_download_rule_finds_the_path_where_x3_puts_it():
    # auditd numérote les arguments tels que tapés : a0 = programme, puis
    # chaque option ; « wget -q -O /tmp/… url » place donc le chemin en a3.
    x3 = next(s for s in scenarios.load_all(REPO / "purple" / "scenarios") if s["id"] == "X3")
    argv = shlex.split(next(step["run"] for step in x3["steps"] if step["on"] == "target"))
    position = next(i for i, arg in enumerate(argv) if arg.startswith("/tmp/"))
    found = dict(selectors(auditd_rules()["lab_tool_download_tmp"]))
    assert argv[0] in found["a0"]
    assert "/tmp/" in found.get(f"a{position}|startswith", []), f"chemin attendu en a{position}"
