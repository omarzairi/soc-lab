"""Tests du calcul des règles de pare-feu à partir de la matrice des flux."""

from pathlib import Path

import yaml

from labconfig import firewall_rules, from_dict, load

CONFIG = Path(__file__).resolve().parents[2] / "config"


def rules_for(vm: str, cfg=None) -> list[dict]:
    return firewall_rules(cfg or load(CONFIG), vm)


def test_firewall_ssh_admin_from_controller():
    expected = {
        "net": "admin",
        "saddr": "192.168.99.5",
        "proto": "tcp",
        "ports": [22],
        "flow": "ssh-admin",
    }
    assert expected in rules_for("kali")


def test_firewall_host_alias():
    expected = {
        "net": "socmgmt",
        "saddr": "192.168.20.1",
        "proto": "tcp",
        "ports": [8000],
        "flow": "analyst-splunk",
    }
    assert expected in rules_for("splunk")


def test_firewall_group_expansion():
    s2s = [r for r in rules_for("splunk") if r["flow"] == "splunk-s2s"]
    assert sorted(r["saddr"] for r in s2s) == ["192.168.20.10", "192.168.20.11"]


def test_firewall_includes_decoy_when_deception_enabled():
    data = yaml.safe_load((CONFIG / "lab.yml").read_text(encoding="utf-8"))
    data["lots"]["deception"] = True
    s2s = [r for r in rules_for("splunk", from_dict(data)) if r["flow"] == "splunk-s2s"]
    assert "192.168.20.21" in {r["saddr"] for r in s2s}


def test_firewall_any_protocol_has_no_ports():
    rules = [r for r in rules_for("target") if r["flow"] == "monitored-services"]
    assert rules == [
        {
            "net": "monitored",
            "saddr": "192.168.10.10",
            "proto": "any",
            "ports": None,
            "flow": "monitored-services",
        }
    ]


def test_firewall_ignores_flows_to_other_vms():
    assert not [r for r in rules_for("kali") if r["flow"] == "splunk-s2s"]


def test_firewall_ntp_from_all_to_controller_excludes_self():
    ntp = [r for r in rules_for("controller") if r["flow"] == "ntp"]
    sources = {r["saddr"] for r in ntp}
    assert "192.168.99.210" in sources  # kali se synchronise aussi
    assert "192.168.99.5" not in sources  # pas de règle du contrôleur vers lui-même
