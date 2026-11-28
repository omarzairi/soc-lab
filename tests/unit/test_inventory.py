"""Tests de l'inventaire dynamique Ansible (exécuté comme Ansible le fait)."""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "ansible" / "inventory" / "lab_inventory.py"
FIXTURE = REPO / "tests" / "fixtures" / "minimal"


def run_inventory(tmp_path: Path, *args: str, provider: str = "vmware_desktop") -> dict:
    provider_file = tmp_path / "provider"
    provider_file.write_text(provider)
    env = {**os.environ, "LAB_CONFIG_DIR": str(FIXTURE), "LAB_PROVIDER_FILE": str(provider_file)}
    result = subprocess.run(
        [sys.executable, str(SCRIPT), *args], env=env, capture_output=True, text=True, check=True
    )
    return json.loads(result.stdout)


def test_inventory_list_groups_and_hostvars(tmp_path):
    inventory = run_inventory(tmp_path, "--list")
    assert inventory["sensors"]["hosts"] == ["sensor"]
    assert inventory["_meta"]["hostvars"]["sensor"]["ansible_host"] == "192.168.99.111"


def test_inventory_excludes_disabled_lot(tmp_path):
    inventory = run_inventory(tmp_path, "--list")
    assert "decoy" not in inventory["_meta"]["hostvars"]
    assert inventory["forwarders"]["hosts"] == ["sensor"]


def test_inventory_segment_macs_follow_provider(tmp_path):
    vmware = run_inventory(tmp_path, "--list")["_meta"]["hostvars"]
    assert vmware["kali"]["lab_segment_macs"] == {"monitored": "00:50:56:3a:10:0a"}
    assert vmware["sensor"]["lab_segment_macs"] == {"capture": "00:50:56:3a:10:fe"}
    assert vmware["splunk"]["lab_segment_macs"] == {}
    virtualbox = run_inventory(tmp_path, "--list", provider="virtualbox")["_meta"]["hostvars"]
    assert virtualbox["kali"]["lab_segment_macs"] == {"monitored": "08:00:27:3a:10:0a"}


def test_inventory_global_vars(tmp_path):
    variables = run_inventory(tmp_path, "--list")["all"]["vars"]
    assert ["192.168.20.30", ["splunk", "splunk.socmgmt"]] in variables["lab_hosts_entries"]
    assert variables["lab_artifacts"]["ubuntu-vmware"]["relpath"] == "boxes/u.box"


def test_inventory_host_mode(tmp_path):
    hostvars = run_inventory(tmp_path, "--host", "kali")
    assert hostvars["ansible_host"] == "192.168.99.210"


def test_inventory_capture_nic_has_no_ip(tmp_path):
    hostvars = run_inventory(tmp_path, "--list")["_meta"]["hostvars"]
    assert hostvars["sensor"]["lab_nics"] == {"admin": "192.168.99.111", "socmgmt": "192.168.20.11"}


def test_inventory_exposes_ips_lots_and_networks(tmp_path):
    variables = run_inventory(tmp_path, "--list")["all"]["vars"]
    assert variables["lab_ips"]["splunk"] == {"admin": "192.168.99.130", "socmgmt": "192.168.20.30"}
    assert "decoy" not in variables["lab_ips"]
    assert variables["lab_lots"] == {"deception": False}
    assert variables["lab_networks"]["socmgmt"] == {
        "cidr": "192.168.20.0/24",
        "host_ip": "192.168.20.1",
    }


def test_inventory_rejects_invalid_config(tmp_path):
    bad = tmp_path / "bad"
    bad.mkdir()
    text = (FIXTURE / "lab.yml").read_text(encoding="utf-8")
    (bad / "lab.yml").write_text(text.replace("192.168.20.30", "192.168.20.11"), encoding="utf-8")
    (bad / "artifacts.tsv").write_text((FIXTURE / "artifacts.tsv").read_text(encoding="utf-8"))
    env = {**os.environ, "LAB_CONFIG_DIR": str(bad), "LAB_PROVIDER_FILE": str(tmp_path / "none")}
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--list"], env=env, capture_output=True, text=True
    )
    assert result.returncode == 1
    assert "192.168.20.11" in result.stderr


def test_inventory_exposes_settings_from_real_config(tmp_path):
    provider_file = tmp_path / "provider"
    provider_file.write_text("vmware_desktop")
    env = {
        **os.environ,
        "LAB_CONFIG_DIR": str(REPO / "config"),
        "LAB_PROVIDER_FILE": str(provider_file),
    }
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--list"], env=env, capture_output=True, text=True, check=True
    )
    variables = json.loads(result.stdout)["all"]["vars"]
    assert variables["lab_settings"]["response_containment"] == "dry-run"
    assert variables["lab_versions"]["wazuh"] == "4.14.11"
