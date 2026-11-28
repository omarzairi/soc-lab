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


def test_single_quoted_fields_only_in_eval_and_where():
    # 'champ' désigne un champ seulement dans les expressions d'eval/where ;
    # ailleurs (stats, table…) les apostrophes font partie du nom :
    # values('a.b') ne lit pas le champ a.b et le résultat reste vide.
    macros = {
        f"macro {k}": v for k, v in stanzas(APPS / "soc_lab/default/macros.conf").items()
    }
    for name, body in {**searches(), **macros}.items():
        match = re.search(r"^(?:search|definition) = (.+)$", body, re.MULTILINE)
        if not match:
            continue
        text = re.sub(r'"(?:[^"\\]|\\.)*"', '""', match.group(1))  # chaînes ignorées
        for segment in text.split("|"):
            command = segment.split()[0] if segment.split() else ""
            if command not in ("eval", "where"):
                assert "'" not in segment, (name, segment.strip())


def test_zeek_ssh_does_not_invent_a_user_field():
    # SSH est chiffré : ssh.log de Zeek ne contient aucun nom de compte
    # (champ « username » inexistant), user y serait toujours vide.
    props = stanzas(APPS / "TA-soc-lab/default/props.conf")
    assert "EVAL-user" not in props["zeek:ssh"]


def test_risk_chain_needs_two_techniques_not_one_multi_tactic_detection():
    # Une technique peut relever de plusieurs tactiques (T1078 de 100101 en a
    # quatre) : à elle seule, elle franchirait « au moins 2 tactiques ».
    search = searches()["SOC-COR-02 Score de risque"].split("search = ", 1)[1]
    assert "dc(technique_id) as technique_count" in search
    where = re.search(r"\| where ([^|]+)", search).group(1).replace(" ", "")
    assert "technique_count>=2" in where and "tactics>=2" in where


def test_risk_feed_keeps_host_only_detections():
    # auditd, useradd, FIM : aucune adresse dans data.srcip, donc src nul.
    # Comme SOC-ALR-06 à 08, l'alimentation du risque se rabat sur l'agent
    # AVANT d'écarter les événements sans source.
    search = searches()["SOC-RSK-01 Alimentation risque"].split("search = ", 1)[1]
    fallback = search.find("src=coalesce(src, agent)")
    assert 0 <= fallback < search.index("where isnotnull(src)")


def test_suricata_rules_on_the_server_response_put_the_client_in_src():
    # Une règle qui reconnaît la RÉPONSE du serveur voit un paquet émis par la
    # victime : sans inversion, src serait la cible, et le risque comme la
    # réponse viseraient la mauvaise machine.
    rules = (REPO / "detections/suricata/local.rules").read_text(encoding="utf-8")
    response = {
        re.search(r"sid:(\d+);", rule).group(1)
        for rule in rules.replace("\\\n", " ").splitlines()
        if "sid:" in rule and re.search(r"\b(to_client|from_server)\b", rule)
    }
    # 1000009 vaut dans les deux sens : dans X8, le jeton part dans la réponse HTTP.
    response.add("1000009")
    props = stanzas(APPS / "TA-soc-lab/default/props.conf")["suricata:eve"]
    for field, swapped, kept in (
        ("src", "dest_ip", "src_ip"),
        ("dest", "src_ip", "dest_ip"),
        ("src_port", "dest_port", "src_port"),
        ("dest_port", "src_port", "dest_port"),
    ):
        expression = re.search(rf"^EVAL-{field} = (.+)$", props, re.MULTILINE).group(1)
        assert set(re.findall(r"\b\d{7}\b", expression)) == response, field
        assert expression.replace(" ", "").endswith(f",{swapped},{kept})"), field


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
            "url": "https://soar.socmgmt:8443/hooks",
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
        action.check_url("http://soar.socmgmt:8443/hooks")
    except ValueError:
        return
    raise AssertionError("une adresse http:// doit être refusée")


def test_alert_action_sends_the_token_in_a_header_read_from_a_file(tmp_path, monkeypatch):
    # Le jeton n'est ni dans l'URL (journaux d'accès, messages d'erreur) ni
    # dans un paramètre de configuration lisible par l'API REST de Splunk.
    action = load_action()
    token_file = tmp_path / "soc_responder.token"
    token_file.write_text("W" * 40 + "\n", encoding="utf-8")
    sent = {}

    class Response:
        status = 202

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, context=None, timeout=None):
        sent["url"] = request.full_url
        sent["auth"] = request.get_header("Authorization")
        return Response()

    monkeypatch.setattr(action.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(action.ssl, "create_default_context", lambda cafile=None: None)
    status = action.send(
        {"search_name": "x"},
        "https://soar.socmgmt:8443/hooks",
        "/etc/lab/pki/ca.crt",
        5,
        token_file=str(token_file),
    )
    assert status == 202
    assert sent["url"] == "https://soar.socmgmt:8443/hooks"
    assert sent["auth"] == "Bearer " + "W" * 40
