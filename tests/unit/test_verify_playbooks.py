"""Playbooks de vérification (« lab verify ») : ils doivent passer sur un
laboratoire neuf, sans qu'aucune attaque n'ait été jouée.
"""

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
VERIFY = REPO / "ansible" / "playbooks" / "verify"


def play_vars(name: str) -> dict:
    (play,) = yaml.safe_load((VERIFY / name).read_text(encoding="utf-8"))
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
