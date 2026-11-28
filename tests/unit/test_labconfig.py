"""Tests de la bibliothèque labconfig : chargement, validation, /etc/hosts, artefacts."""

from pathlib import Path

import yaml

from labconfig import enabled_vms, from_dict, hosts_entries, load, load_artifacts, validate

REPO = Path(__file__).resolve().parents[2]
CONFIG = REPO / "config"


def real_data() -> dict:
    return yaml.safe_load((CONFIG / "lab.yml").read_text(encoding="utf-8"))


def test_validate_real_config_is_clean():
    assert validate(load(CONFIG)) == []


def test_validate_rejects_duplicate_ip():
    data = real_data()
    data["vms"]["grafana"]["nics"]["socmgmt"] = "192.168.20.30"  # IP déjà prise par splunk
    errors = validate(from_dict(data))
    assert any("192.168.20.30" in e and "splunk" in e and "grafana" in e for e in errors)


def test_validate_rejects_ip_outside_cidr():
    data = real_data()
    data["vms"]["kali"]["nics"]["monitored"] = "192.168.20.5"
    errors = validate(from_dict(data))
    assert any("kali" in e and "monitored" in e for e in errors)


def test_validate_rejects_unknown_flow_endpoint():
    data = real_data()
    data["flows"].append(
        {
            "id": "x",
            "from": "nobody",
            "to": "splunk",
            "proto": "tcp",
            "ports": [1],
            "net": "socmgmt",
            "lot": "siem",
        }
    )
    errors = validate(from_dict(data))
    assert any("nobody" in e for e in errors)


def test_validate_rejects_missing_profile_size():
    data = real_data()
    del data["profiles"]["lite"]["splunk"]
    errors = validate(from_dict(data))
    assert any("splunk" in e and "lite" in e for e in errors)


def test_disabled_lot_vm_excluded():
    names = [vm.name for vm in enabled_vms(load(CONFIG))]
    assert "decoy" not in names
    assert "controller" in names


def test_enabled_lot_vm_included():
    data = real_data()
    data["lots"]["deception"] = True
    assert "decoy" in [vm.name for vm in enabled_vms(from_dict(data))]


def test_hosts_entries_kali_has_bare_name_on_monitored():
    entries = dict(hosts_entries(load(CONFIG)))
    assert entries["192.168.10.10"] == ["kali.monitored", "kali"]
    assert entries["192.168.20.30"] == ["splunk", "splunk.socmgmt"]
    assert entries["192.168.10.20"] == ["target.monitored"]
    assert entries["192.168.99.210"] == ["kali.admin"]


def test_hosts_entries_skip_capture_nic():
    entries = dict(hosts_entries(load(CONFIG)))
    assert all("sensor.monitored" not in names for names in entries.values())


def test_load_artifacts_skips_comments():
    artifacts = load_artifacts(CONFIG / "artifacts.tsv")
    zeek = {key for key, a in artifacts.items() if a.relpath.startswith("packages/zeek/")}
    assert set(artifacts) - zeek == {
        "ubuntu-vmware",
        "ubuntu-virtualbox",
        "kali-vmware",
        "kali-virtualbox",
        "splunk-enterprise",
        "splunk-forwarder",
    }
    assert len(zeek) == 10
    assert artifacts["splunk-enterprise"].algo == "sha512"


def test_validate_rejects_unknown_containment_mode():
    data = real_data()
    data["settings"]["response_containment"] = "maybe"
    errors = validate(from_dict(data))
    assert any("response_containment" in e for e in errors)
