"""Playbooks de vérification (« lab verify ») : ils doivent passer sur un
laboratoire neuf, sans qu'aucune attaque n'ait été jouée.
"""

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
VERIFY = REPO / "ansible" / "playbooks" / "verify"


def plays(name: str) -> list[dict]:
    return yaml.safe_load((VERIFY / name).read_text(encoding="utf-8"))


def play_vars(name: str) -> dict:
    (play,) = plays(name)
    return play["vars"]


def test_siem_non_zero_checks_do_not_need_an_alert():
    # Le trafic de vérification (requête HTTP marquée) ne déclenche aucune
    # règle : un contrôle « count > 0 » sur event_type=alert échouerait.
    for check in play_vars("siem.yml")["verify_checks"]:
        assert "event_type=alert" not in check["search"], check["name"]


def test_siem_checks_suricata_normalized_fields_on_ordinary_events():
    searches = [c["search"] for c in play_vars("siem.yml")["verify_checks"]]
    suricata = [s for s in searches if "index=nids_suricata" in s and "isnotnull" in s]
    assert suricata, "aucun contrôle des champs normalisés de Suricata"
    for field in ("src", "dest", "transport"):
        assert all(f"isnotnull({field})" in s for s in suricata)


def webhook_post() -> tuple[dict, dict]:
    for play in plays("response.yml"):
        for task in play["tasks"]:
            uri = task.get("ansible.builtin.uri", {})
            if str(uri.get("url", "")).endswith("/hooks"):
                return play, uri
    raise AssertionError("aucun envoi d'alerte synthétique au webhook")


def test_response_posts_a_synthetic_alert_from_the_only_allowed_source():
    # allowed_sources de soc-responder : l'adresse socmgmt de Splunk seule.
    play, uri = webhook_post()
    assert play["hosts"] == "splunk"
    assert uri["method"] == "POST"
    assert uri["headers"]["Authorization"] == "Bearer {{ soar_webhook_token }}"
    assert "soar_webhook_token" not in uri["url"]


def test_response_synthetic_alert_can_never_block_a_lab_machine():
    play, _ = webhook_post()
    alert = play["vars"]["verify_alert"]
    lab = yaml.safe_load((REPO / "config" / "lab.yml").read_text(encoding="utf-8"))
    lab_addresses = {a for vm in lab["vms"].values() for a in vm["nics"].values()}
    assert alert["src"] not in lab_addresses
    # Destination sans agent Wazuh : soc-responder refuse le confinement.
    assert alert["dest"] not in lab_addresses
