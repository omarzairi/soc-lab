"""Tests statiques du contenu de détection réseau (lot 2).

Ils tournent partout (Windows, CI) sans Suricata ni Zeek : ils vérifient la
STRUCTURE des règles et la cohérence avec les contrats (docs/fr/contrats.md,
§ 9.1 et § 9.4). Le comportement réel des moteurs est vérifié à part, sur des
pcaps, par detections/tests/suricata/run.sh et detections/tests/zeek/run.sh.
"""

from __future__ import annotations

import csv
import importlib.util
import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
DETECTIONS = REPO / "detections"
LOCAL_RULES = DETECTIONS / "suricata" / "local.rules"
ATTACK_DIR = DETECTIONS / "attack"
CSV_HEADER = [
    "source",
    "detection_id",
    "detection_name",
    "technique_id",
    "technique_name",
    "tactic",
]
TACTICS = {
    "reconnaissance",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
}
SID_MIN, SID_MAX = 1000001, 1000019
REQUIRED_SIDS = set(range(1000001, 1000010))


def parse_rules(text: str) -> list[dict]:
    """Découpe le fichier comme Suricata : « \\ » en fin de ligne = suite de la règle.

    Retourne, pour chaque règle, son texte complet et le bloc de commentaires
    qui la précède immédiatement.
    """
    rules: list[dict] = []
    comments: list[str] = []
    buffer = ""
    for raw in text.splitlines():
        if not buffer:
            if not raw.strip():
                comments = []
                continue
            if raw.startswith("#"):
                comments.append(raw)
                continue
        line = raw.rstrip()
        if line.endswith("\\"):
            buffer += line[:-1]
            continue
        buffer += line
        rules.append({"text": buffer, "comments": comments})
        buffer, comments = "", []
    assert not buffer, "règle non terminée en fin de fichier"
    return rules


def options(rule: str) -> dict[str, list[str]]:
    """Options d'une règle (clé -> valeurs), en respectant les guillemets."""
    body = rule[rule.index("(") + 1 : rule.rindex(")")]
    result: dict[str, list[str]] = {}
    current, in_quotes, escaped = "", False, False
    for char in body:
        if escaped:
            current += char
            escaped = False
            continue
        if char == "\\":
            current += char
            escaped = True
            continue
        if char == '"':
            in_quotes = not in_quotes
        if char == ";" and not in_quotes:
            if current.strip():
                key, _, value = current.strip().partition(":")
                result.setdefault(key.strip(), []).append(value.strip())
            current = ""
            continue
        current += char
    return result


def metadata(rule: str) -> dict[str, str]:
    values = options(rule).get("metadata", [""])[0]
    pairs = (item.strip().split(" ", 1) for item in values.split(","))
    return {pair[0]: pair[1] for pair in pairs if len(pair) == 2}


@pytest.fixture(scope="module")
def rules() -> list[dict]:
    return parse_rules(LOCAL_RULES.read_text(encoding="utf-8"))


def sid(rule: dict) -> int:
    return int(options(rule["text"])["sid"][0])


def read_csv(name: str) -> list[dict]:
    with (ATTACK_DIR / name).open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == CSV_HEADER
        return list(reader)


# --- Règles Suricata ---------------------------------------------------------


def test_sids_unique_and_in_lab_range(rules):
    sids = [sid(rule) for rule in rules]
    assert len(sids) == len(set(sids)), "SID en double"
    assert all(SID_MIN <= value <= SID_MAX for value in sids)
    assert set(sids) >= REQUIRED_SIDS, "SID du contrat § 9.1 manquants"


def test_each_rule_is_documented_and_complete(rules):
    for rule in rules:
        opts = options(rule["text"])
        name = f"SID {sid(rule)}"
        assert rule["text"].startswith("alert "), name
        assert opts["msg"][0].startswith('"SOCLAB '), name
        assert opts["msg"][0].isascii(), f"{name} : msg doit rester en ASCII"
        assert "classtype" in opts, name
        assert "rev" in opts, name
        assert len(rule["comments"]) >= 3, f"{name} : bloc de commentaires manquant"
        assert any(f"SID {sid(rule)}" in line for line in rule["comments"]), name


def test_each_rule_has_mitre_metadata(rules):
    for rule in rules:
        meta = metadata(rule["text"])
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", meta.get("mitre_technique_id", "")), sid(rule)
        assert re.fullmatch(r"TA\d{4}", meta.get("mitre_tactic_id", "")), sid(rule)


def test_honeytoken_rule_uses_the_shared_value(rules):
    soc = yaml.safe_load(
        (REPO / "ansible/inventory/group_vars/all/soc.yml").read_text(encoding="utf-8")
    )
    key = soc["soc_honeytokens"]["aws_access_key_id"]
    rule = next(rule for rule in rules if sid(rule) == 1000009)
    assert f'content:"{key}"' in rule["text"]


def test_attack_csv_matches_rules(rules):
    rows = read_csv("suricata.csv")
    by_sid = {int(row["detection_id"]): row for row in rows}
    assert len(by_sid) == len(rows), "detection_id en double dans suricata.csv"
    assert set(by_sid) == {sid(rule) for rule in rules}
    for rule in rules:
        row = by_sid[sid(rule)]
        assert row["source"] == "suricata"
        assert row["technique_id"] == metadata(rule["text"])["mitre_technique_id"]
        assert set(row["tactic"].split("|")) <= TACTICS


SQLI_POSITIVE = [
    "/dvwa/vulnerabilities/sqli/?id=1' UNION SELECT user, password FROM users-- -&Submit=Submit",
    "/dvwa/vulnerabilities/sqli/?id=1' or '1'='1&Submit=Submit",
    "/dvwa/vulnerabilities/sqli/?id=%' or '0'='0&Submit=Submit",
    "/dvwa/vulnerabilities/sqli/?id=1 AND 5913=5913&Submit=Submit",
    "/dvwa/vulnerabilities/sqli/?id=1' AND SLEEP(5) AND 'aBcD'='aBcD&Submit=Submit",
    "/item?id=1 AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))",
    "/item?id=1 UNION ALL SELECT NULL,NULL,CONCAT(0x71,0x71)-- -",
    "/item?id=1 ORDER BY 3-- -",
    "username=admin' OR '1'='1&password=x&Login=Login",
]
SQLI_NEGATIVE = [
    "/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit",
    "/search?q=rock and roll&lang=fr",
    "/index.php?page=about",
    "/blog/2026/11/order-by-date",
    "username=admin&password=password&Login=Login",
]


@pytest.mark.parametrize("rule_sid", [1000002, 1000003])
def test_sqli_expression_matches_known_payloads(rules, rule_sid):
    """L'expression PCRE de la règle, interprétée par Python (syntaxe compatible)."""
    rule = next(rule for rule in rules if sid(rule) == rule_sid)
    pcre = options(rule["text"])["pcre"][0]
    match = re.fullmatch(r'"/(.*)/i"', pcre)
    assert match, pcre
    expression = re.compile(match.group(1), re.IGNORECASE)
    for sample in SQLI_POSITIVE:
        assert expression.search(sample), f"non détecté : {sample}"
    for sample in SQLI_NEGATIVE:
        assert not expression.search(sample), f"faux positif : {sample}"


# --- Scripts Zeek ------------------------------------------------------------

ZEEK_SITE = DETECTIONS / "zeek" / "site"
CONTRACT_NOTICES = {"Port_Scan", "SSH_Bruteforce", "HTTP_Attack_Tool", "SQL_Injection"}


def zeek_notices() -> set[str]:
    """Notices déclarées par le module SOCLab (main.zeek)."""
    text = (ZEEK_SITE / "main.zeek").read_text(encoding="utf-8")
    block = re.search(r"redef enum Notice::Type \+= \{(.*?)\};", text, re.S)
    assert block, "déclaration des notices introuvable"
    names = re.findall(r"^\s*([A-Za-z_]+),\s*$", block.group(1), re.M)
    return {f"SOCLab::{name}" for name in names}


def test_zeek_module_declares_contract_notices():
    assert zeek_notices() == {f"SOCLab::{name}" for name in CONTRACT_NOTICES}


def test_zeek_load_file_loads_every_script():
    text = (ZEEK_SITE / "__load__.zeek").read_text(encoding="utf-8")
    loaded = set(re.findall(r"^@load \./([\w-]+)$", text, re.M))
    scripts = {path.stem for path in ZEEK_SITE.glob("*.zeek")} - {"__load__"}
    assert loaded == scripts


def test_zeek_intel_file_path_matches_contract():
    text = (ZEEK_SITE / "intel.zeek").read_text(encoding="utf-8")
    assert '"/opt/zeek/share/zeek/site/lab/intel/misp.intel"' in text


def test_zeek_attack_csv_matches_notices():
    rows = read_csv("zeek.csv")
    ids = [row["detection_id"] for row in rows]
    assert len(ids) == len(set(ids)), "detection_id en double dans zeek.csv"
    assert zeek_notices() <= set(ids)
    for row in rows:
        assert row["source"] == "zeek"
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", row["technique_id"])
        assert set(row["tactic"].split("|")) <= TACTICS


# --- Pcaps et résultats attendus ---------------------------------------------

TESTS = DETECTIONS / "tests"


def expected(engine: str) -> dict[str, set[str]]:
    """Lit expected.yml avec le même analyseur que run.sh (expected.py)."""
    spec = importlib.util.spec_from_file_location("expected", TESTS / "expected.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.load(TESTS / engine / "expected.yml")


@pytest.mark.parametrize("engine", ["suricata", "zeek"])
def test_expectations_cover_exactly_the_committed_pcaps(engine):
    pcaps = {path.name for path in (TESTS / "pcaps").glob("*.pcap")}
    assert set(expected(engine)) == pcaps


def test_every_suricata_rule_is_exercised_by_a_pcap(rules):
    exercised = set().union(*expected("suricata").values())
    assert {str(sid(rule)) for rule in rules} == exercised
    assert expected("suricata")["benign_browsing.pcap"] == set()


def test_every_zeek_notice_is_exercised_by_a_pcap():
    exercised = set().union(*expected("zeek").values())
    assert zeek_notices() == exercised
    assert expected("zeek")["benign_browsing.pcap"] == set()
