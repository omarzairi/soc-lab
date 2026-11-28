"""soc-responder : durcissement après revue de sécurité (lot 7).

Champs d'alerte validés avant d'atteindre une recherche SPL ou le pare-feu,
blocage limité aux agents de la destination, suppression des doublons qui ne
retarde jamais un blocage réel, levées auditées.
"""

import pytest
from test_responder import PAYLOAD, Fakes, client

from responder.guardrails import can_block

HOOK = "/hooks"
ADMIN = {"Authorization": "Bearer " + "A" * 40}


def alert(**result):
    return {**PAYLOAD, "result": {**PAYLOAD["result"], **result}}


# --- validation des champs -----------------------------------------------------


@pytest.mark.parametrize(
    "src",
    [
        '192.168.10.10" | delete',
        "192.168.10.10 OR index=*",
        "a" * 80,
        "",
    ],
)
def test_source_that_could_inject_spl_is_rejected(src):
    fakes = Fakes()
    assert client(fakes).post(HOOK, json=alert(src=src)).status_code == 422
    assert fakes.events == [] and fakes.alerts == []


def test_agent_name_as_source_opens_a_case_without_blocking():
    # SOC-ALR-07 : src = coalesce(src, agent) peut valoir « target ».
    fakes = Fakes()
    payload = {**alert(src="target"), "search_name": "SOC-ALR-07 Web shell"}
    assert client(fakes, containment_mode="enabled").post(HOOK, json=payload).status_code == 202
    assert fakes.alerts and fakes.blocks == []


@pytest.mark.parametrize("ip", ["::ffff:192.168.10.10", "fe80::1", "target"])
def test_only_ipv4_addresses_can_be_blocked(ip):
    assert can_block(ip, ["192.168.20.0/24"], [])[0] is False


def test_unparsable_alert_time_falls_back_to_reception_time():
    fakes = Fakes()
    client(fakes).post(HOOK, json=alert(first_time="n/a", last_time=None))
    assert any(e["event_type"] == "received" for e in fakes.events)
    assert not any(e["event_type"] == "error" for e in fakes.events)


def test_non_ascii_token_is_refused_not_a_server_error():
    headers = {"Authorization": "Bearer é".encode("latin-1")}  # octets bruts
    assert client(Fakes()).post(HOOK, json=PAYLOAD, headers=headers).status_code == 403


# --- blocage limité à la destination -------------------------------------------


AGENTS = {"192.168.10.20": "target", "192.168.10.30": "decoy"}


def test_unknown_destination_is_refused_instead_of_blocking_everywhere():
    fakes = Fakes()
    c = client(fakes, containment_mode="enabled", agents=AGENTS)
    c.post(HOOK, json=alert(dest="192.168.10.99"))
    assert fakes.blocks == []
    skipped = [e for e in fakes.events if e["event_type"] == "skipped"]
    assert skipped and "destination" in skipped[0]["detail"]


def test_each_known_destination_of_a_multi_target_alert_is_blocked():
    fakes = Fakes()
    c = client(fakes, containment_mode="enabled", agents=AGENTS)
    c.post(HOOK, json=alert(dest="192.168.10.20,192.168.10.30"))
    assert sorted(fakes.blocks) == [
        ("decoy", "192.168.10.10", 300),
        ("target", "192.168.10.10", 300),
    ]


# --- suppression des doublons --------------------------------------------------


def test_duplicate_window_never_outlasts_the_block():
    fakes = Fakes()
    clock = [1000.0]
    c = client(
        fakes,
        containment_mode="enabled",
        block_ttl_s=300,
        idempotency_window_s=600,
        clock=lambda: clock[0],
    )
    c.post(HOOK, json=PAYLOAD)
    clock[0] += 301  # le premier blocage a expiré : l'attaque continue
    c.post(HOOK, json=PAYLOAD)
    assert len(fakes.blocks) == 2


def test_dry_run_alert_does_not_suppress_a_real_block():
    fakes = Fakes()
    c = client(fakes)
    c.post(HOOK, json=PAYLOAD)
    c.put("/api/v1/mode", json={"containment": "enabled"}, headers=ADMIN)
    c.post(HOOK, json=PAYLOAD)
    assert fakes.blocks == [("target", "192.168.10.10", 300)]


def test_failed_response_is_not_remembered_as_done():
    class FlakyWazuh(Fakes):
        attempts = 0

        def block(self, agent, ip, ttl):
            self.attempts += 1
            if self.attempts == 1:
                raise OSError("API Wazuh injoignable")
            super().block(agent, ip, ttl)

    fakes = FlakyWazuh()
    c = client(fakes, containment_mode="enabled")
    c.post(HOOK, json=PAYLOAD)
    c.post(HOOK, json=PAYLOAD)
    assert fakes.blocks == [("target", "192.168.10.10", 300)]


# --- levée des blocages --------------------------------------------------------


def test_release_is_audited_and_failures_are_reported():
    class HalfReleased(Fakes):
        def release(self, agent):
            if agent == "decoy":
                raise OSError("agent déconnecté")
            super().release(agent)

    fakes = HalfReleased()
    response = client(fakes, agents=AGENTS).post("/api/v1/release", headers=ADMIN)
    assert response.status_code == 502
    assert response.json()["released"] == ["target"]
    assert "decoy" in response.json()["failed"]
    released = [e for e in fakes.events if e["event_type"] == "released"]
    assert released and released[0]["result"] == "partial"


def test_release_resets_duplicate_suppression():
    # Après la levée (fin de scénario), la même attaque doit être rebloquée.
    fakes = Fakes()
    c = client(fakes, containment_mode="enabled")
    c.post(HOOK, json=PAYLOAD)
    c.post("/api/v1/release", headers=ADMIN)
    c.post(HOOK, json=PAYLOAD)
    assert len(fakes.blocks) == 2
