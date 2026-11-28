"""Configuration rendue de soc-responder (lot 7) : agents et liste blanche.

Les machines défendues du réseau surveillé ne sont jamais bloquées
automatiquement : une adresse usurpée par Kali ne doit pas pouvoir couper la
cible elle-même. Seul l'attaquant reste blocable.
"""

from pathlib import Path

import jinja2
import yaml

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = REPO / "ansible" / "roles" / "soc_responder" / "templates" / "config.yml.j2"
LAB_IPS = {
    "kali": {"admin": "192.168.99.210", "monitored": "192.168.10.10"},
    "target": {"admin": "192.168.99.120", "monitored": "192.168.10.20"},
    "decoy": {"admin": "192.168.99.130", "monitored": "192.168.10.30"},
    "sensor": {"admin": "192.168.99.111", "monitored": "capture"},
    "splunk": {"admin": "192.168.99.112", "socmgmt": "192.168.20.12"},
}


def render(groups: dict, lab_ips: dict = LAB_IPS) -> dict:
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)
    text = env.from_string(TEMPLATE.read_text(encoding="utf-8")).render(
        groups=groups,
        lab_ips=lab_ips,
        lab_settings={"response_containment": "dry-run", "response_block_ttl_s": 300},
        lab_lots={"cti": False},
        lab_networks={
            "socmgmt": {"cidr": "192.168.20.0/24"},
            "admin": {"cidr": "192.168.99.0/24"},
        },
        soar_webhook_token="W",
        soar_admin_token="A",
        soc_splunk_api_url="https://splunk.socmgmt:8089",
        soc_responder_splunk_token="S",
        soc_wazuh_api_url="https://wazuh.socmgmt:55000",
        wazuh_api_responder_password="P",
        soc_iris_url="https://soar.socmgmt",
        iris_admin_api_key="I",
        soc_misp_url="https://misp.socmgmt",
        misp_admin_key="M",
    )
    return yaml.safe_load(text)


GROUPS = {"attackers": ["kali"], "wazuh_agents": ["target", "decoy"], "sensors": ["sensor"]}


def test_defended_hosts_are_allowlisted_but_not_the_attacker():
    config = render(GROUPS)
    assert sorted(config["allowlist"]) == ["192.168.10.20", "192.168.10.30"]


def test_each_monitored_agent_address_maps_to_its_agent():
    assert render(GROUPS)["agents"] == {"192.168.10.20": "target", "192.168.10.30": "decoy"}


def test_minimal_lab_renders_empty_collections_not_null():
    lab_ips = {"kali": LAB_IPS["kali"], "splunk": LAB_IPS["splunk"]}
    config = render({"attackers": ["kali"]}, lab_ips)
    assert config["allowlist"] == [] and config["agents"] == {}
