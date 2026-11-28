"""soc-responder : authentification, garde-fous, playbooks et journal d'audit."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from responder.app import create_app
from responder.config import Settings
from responder.guardrails import Deduplicator, can_block
from responder.playbooks import load_playbooks

HERE = Path(__file__).resolve().parents[1]
PAYLOAD = {
    "search_name": "SOC-ALR-02 Brute force SSH",
    "sid": "sid1",
    "app": "soc_lab",
    "owner": "nobody",
    "results_link": "https://splunk.socmgmt:8000/x",
    "result": {
        "src": "192.168.10.10",
        "dest": "192.168.10.20",
        "rule_id": "100100",
        "first_time": "1764320000",
        "last_time": "1764320030",
        "count": "27",
    },
}


class Fakes:
    def __init__(self):
        self.events, self.blocks, self.alerts, self.released, self.sightings = [], [], [], [], []

    # Splunk
    def record(self, event):
        self.events.append(event)

    def related(self, src, minutes=15):
        return [{"sourcetype": "wazuh:alerts", "count": "27"}]

    # Wazuh
    def block(self, agent, ip, ttl):
        self.blocks.append((agent, ip, ttl))

    def release(self, agent):
        self.released.append(agent)

    # IRIS
    def create_alert(self, **fields):
        self.alerts.append(fields)
        return 42

    # MISP
    def sighting(self, value):
        self.sightings.append(value)


def settings(**overrides) -> Settings:
    base = {
        "webhook_token": "T" * 40,
        "admin_token": "A" * 40,
        "allowed_sources": ["testclient"],
        "containment_mode": "dry-run",
        "block_ttl_s": 300,
        "agents": {"192.168.10.20": "target"},
        "protected_networks": ["192.168.20.0/24", "192.168.99.0/24"],
        "allowlist": [],
        "idempotency_window_s": 600,
        "misp_enabled": False,
    }
    base.update(overrides)
    return Settings(**base)


# Jeton du webhook transmis dans l'en-tête Authorization (jamais dans l'URL).
HOOK_HEADERS = {"Authorization": "Bearer " + "T" * 40}


def client(fakes, clock=None, **overrides):
    app = create_app(
        settings(**overrides),
        splunk=fakes,
        wazuh=fakes,
        iris=fakes,
        misp=fakes,
        playbooks=load_playbooks(HERE / "playbooks"),
        **({"clock": clock} if clock else {}),
    )
    return TestClient(app, headers=HOOK_HEADERS)


def test_rejects_wrong_token_and_unknown_source():
    fakes = Fakes()
    wrong = {"Authorization": "Bearer WRONG"}
    assert client(fakes).post("/hooks", json=PAYLOAD, headers=wrong).status_code == 403
    assert client(fakes).post("/hooks/" + "T" * 40, json=PAYLOAD).status_code == 404
    assert (
        client(fakes, allowed_sources=["192.168.20.30"])
        .post("/hooks", json=PAYLOAD)
        .status_code
        == 403
    )
    assert fakes.blocks == [] and fakes.alerts == []


def test_dry_run_never_calls_wazuh_but_audits_the_decision():
    fakes = Fakes()
    response = client(fakes).post("/hooks", json=PAYLOAD)
    assert response.status_code == 202
    assert fakes.blocks == []
    contained = [e for e in fakes.events if e["event_type"] == "contained"]
    assert (
        contained and contained[0]["mode"] == "dry-run" and contained[0]["src"] == "192.168.10.10"
    )
    assert contained[0]["mttr_s"] >= 0
    assert fakes.alerts and fakes.alerts[0]["title"].startswith("SOC-ALR-02")


def test_enabled_mode_blocks_on_the_target_agent_with_ttl():
    fakes = Fakes()
    client(fakes, containment_mode="enabled").post("/hooks", json=PAYLOAD)
    assert fakes.blocks == [("target", "192.168.10.10", 300)]


def test_protected_networks_are_never_blocked():
    assert can_block("192.168.20.30", ["192.168.20.0/24"], [])[0] is False
    assert can_block("192.168.99.5", ["192.168.99.0/24"], [])[0] is False
    assert can_block("192.168.10.10", ["192.168.20.0/24"], ["192.168.10.10"])[0] is False
    assert can_block("192.168.10.10", ["192.168.20.0/24"], [])[0] is True
    fakes = Fakes()
    payload = {**PAYLOAD, "result": {**PAYLOAD["result"], "src": "192.168.20.1"}}
    client(fakes, containment_mode="enabled").post("/hooks", json=payload)
    assert fakes.blocks == []
    assert any(e["event_type"] == "skipped" for e in fakes.events)


def test_same_alert_and_source_handled_once_within_window():
    dedup = Deduplicator(600)
    assert dedup.claim(("a", "1.2.3.4"), now=0) is True
    assert dedup.claim(("a", "1.2.3.4"), now=100) is False
    assert dedup.claim(("a", "1.2.3.4"), now=700) is True
    dedup.forget(("a", "1.2.3.4"))
    assert dedup.claim(("a", "1.2.3.4"), now=701) is True
    fakes = Fakes()
    c = client(fakes, containment_mode="enabled")
    c.post("/hooks", json=PAYLOAD)
    c.post("/hooks", json=PAYLOAD)
    assert len(fakes.blocks) == 1


def test_mode_api_requires_admin_token_and_switches_mode():
    fakes = Fakes()
    c = client(fakes)
    assert c.get("/api/v1/mode").status_code == 401
    headers = {"Authorization": "Bearer " + "A" * 40}
    assert c.put("/api/v1/mode", json={"containment": "enabled"}, headers=headers).json() == {
        "containment": "enabled"
    }
    assert c.put("/api/v1/mode", json={"containment": "maybe"}, headers=headers).status_code == 422
    assert c.post("/api/v1/release", headers=headers).status_code == 200
    assert fakes.released == ["target"]


def test_share_is_skipped_when_misp_is_disabled():
    fakes = Fakes()
    payload = {**PAYLOAD, "search_name": "SOC-ALR-09 Interaction leurre"}
    client(fakes).post("/hooks", json=payload)
    assert fakes.sightings == []
    assert any(e["event_type"] == "skipped" and e["playbook"] == "honeypot" for e in fakes.events)


def test_playbooks_cover_contract_triggers():
    triggers = {p["trigger"] for p in load_playbooks(HERE / "playbooks")}
    assert {
        "SOC-ALR-02 Brute force SSH",
        "SOC-COR-01 Scan puis brute force",
        "SOC-ALR-09 Interaction leurre",
        "SOC-ALR-10 IOC MISP",
        "SOC-ALR-07 Web shell",
    } <= triggers


def test_web_shell_playbook_opens_case_without_containment():
    fakes = Fakes()
    payload = {**PAYLOAD, "search_name": "SOC-ALR-07 Web shell"}
    client(fakes, containment_mode="enabled").post("/hooks", json=payload)
    assert fakes.alerts and fakes.blocks == []


@pytest.mark.parametrize("bad", [{}, {"search_name": "x"}])
def test_malformed_payload_is_rejected(bad):
    assert client(Fakes()).post("/hooks", json=bad).status_code == 422
