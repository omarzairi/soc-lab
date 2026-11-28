"""Cohérence des applications Splunk du SOC avec le contrat (§ 8)."""

import importlib.util
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
APPS = REPO / "detections" / "splunk" / "apps"
CONTRACT_SEARCHES = [
    "SOC-ALR-01 Scan de ports",
    "SOC-ALR-02 Brute force SSH",
    "SOC-ALR-03 Modification FIM",
    "SOC-ALR-04 Suricata severite 1",
    "SOC-ALR-05 Attaque web",
    "SOC-ALR-06 Creation de compte",
    "SOC-ALR-07 Web shell",
    "SOC-ALR-08 Jeton piege lu",
    "SOC-ALR-09 Interaction leurre",
    "SOC-ALR-10 IOC MISP",
    "SOC-ALR-11 Inondation SYN",
    "SOC-COR-01 Scan puis brute force",
    "SOC-COR-02 Score de risque",
    "SOC-RSK-01 Alimentation risque",
]
SOURCETYPES = ["suricata:eve", "wazuh:alerts", "cowrie:json", "soar:audit", "purple:result"] + [
    f"zeek:{log}"
    for log in (
        "conn",
        "dns",
        "http",
        "ssh",
        "ssl",
        "notice",
        "weird",
        "files",
        "intel",
        "software",
    )
]


def stanzas(path: Path) -> dict[str, str]:
    """Lit un .conf Splunk : {stanza: texte}, lignes continuées par « \\ » jointes."""
    text = path.read_text(encoding="utf-8").replace("\\\n", " ")
    result, name, body = {}, None, []
    for line in text.splitlines():
        match = re.match(r"^\[(.+)\]\s*$", line)
        if match:
            if name is not None:
                result[name] = "\n".join(body)
            name, body = match.group(1), []
        elif name is not None and not line.lstrip().startswith("#"):
            body.append(line)
    if name is not None:
        result[name] = "\n".join(body)
    return result


def searches() -> dict[str, str]:
    return {
        k: v
        for k, v in stanzas(APPS / "soc_lab/default/savedsearches.conf").items()
        if k != "default"
    }


def test_every_contract_search_exists():
    missing = [name for name in CONTRACT_SEARCHES if name not in searches()]
    assert not missing


def test_cahier_minimums_searches_and_alerts():
    all_searches = searches()
    alerts = [
        n
        for n, body in all_searches.items()
        if "enableSched = 1" in body and n.startswith("SOC-ALR")
    ]
    assert len(all_searches) >= 12
    assert len(alerts) >= 4


def test_cahier_correlation_uses_stats_not_join():
    body = searches()["SOC-COR-01 Scan puis brute force"]
    search = body.split("search = ", 1)[1]
    assert "| stats" in search and not re.search(r"\|\s*join\b", search)
    assert "index=nids_" in body and "index=hids_wazuh" in body


def test_every_contract_sourcetype_has_props():
    props = stanzas(APPS / "TA-soc-lab/default/props.conf")
    assert not [st for st in SOURCETYPES if st not in props]


def test_forwarded_json_sources_are_indexed_not_reparsed():
    props = stanzas(APPS / "TA-soc-lab/default/props.conf")
    for st in (
        "suricata:eve",
        "wazuh:alerts",
        "cowrie:json",
        "source::/opt/zeek/logs/current/*.log",
    ):
        assert "INDEXED_EXTRACTIONS = json" in props[st] and "KV_MODE = none" in props[st], st


def test_normalized_fields_defined_for_detection_sources():
    props = stanzas(APPS / "TA-soc-lab/default/props.conf")
    for st in ("suricata:eve", "wazuh:alerts", "cowrie:json"):
        for field in ("src", "dest", "signature", "rule_id", "severity", "agent", "vendor_product"):
            assert f"EVAL-{field} =" in props[st], (st, field)


def load_action():
    path = APPS / "soc_lab/bin/soc_responder.py"
    spec = importlib.util.spec_from_file_location("soc_responder", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_alert_action_builds_contract_payload():
    splunk_input = {
        "search_name": "SOC-ALR-02 Brute force SSH",
        "sid": "scheduler__nobody__soc_lab__RMD5",
        "app": "soc_lab",
        "owner": "nobody",
        "results_link": "https://splunk.socmgmt:8000/x",
        "session_key": "SECRET",
        "server_uri": "https://127.0.0.1:8089",
        "configuration": {
            "url": "https://soar.socmgmt:8443/hooks/T",
            "ca_file": "/etc/lab/pki/ca.crt",
        },
        "result": {
            "src": "192.168.10.10",
            "dest": "192.168.10.20",
            "rule_id": "100100",
            "count": "27",
        },
    }
    payload = load_action().build_payload(splunk_input)
    assert payload == {
        "search_name": "SOC-ALR-02 Brute force SSH",
        "sid": "scheduler__nobody__soc_lab__RMD5",
        "app": "soc_lab",
        "owner": "nobody",
        "results_link": "https://splunk.socmgmt:8000/x",
        "result": {
            "src": "192.168.10.10",
            "dest": "192.168.10.20",
            "rule_id": "100100",
            "count": "27",
        },
    }
    assert "session_key" not in payload  # la clé de session Splunk ne sort jamais


def test_alert_action_refuses_plain_http():
    action = load_action()
    try:
        action.check_url("http://soar.socmgmt:8443/hooks/T")
    except ValueError:
        return
    raise AssertionError("une adresse http:// doit être refusée")
