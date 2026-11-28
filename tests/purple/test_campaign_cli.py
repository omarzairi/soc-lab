"""Lanceur « lab attack » : chaque scénario est joué sous contrôle.

Mode de confinement non appliqué → scénario non joué ; levée des blocages
ou envoi à Splunk en échec → consignés, résultats conservés ; isolement
perdu en cours de campagne → arrêt, et la campagne est quand même archivée.
"""

import json

import pytest

import purple.__main__ as cli
from purple import interlock

SCENARIO = {"id": "S1", "name": "Scan", "techniques": ["T1046"], "steps": [], "expected": []}
RESULT = {
    "detection": "scan",
    "source": "suricata",
    "technique_id": "T1046",
    "count": 3,
    "status": "detected",
    "detection_delay_s": 4.0,
    "ingestion_lag_s": 1.0,
}


def outcome(scenario_id="S1"):
    return {
        "id": scenario_id,
        "name": "Scan",
        "techniques": ["T1046"],
        "commands": ["nmap -sS 192.168.10.20"],
        "start": "2026-11-28T09:00:00Z",
        "t0": 1.0,
        "steps": [],
        "cleanup": [],
        "results": [dict(RESULT)],
        "false_positives": [],
    }


class FakeSplunk:
    def __init__(self, fail=False):
        self.fail = fail
        self.events = []

    def send_event(self, index, sourcetype, event):
        if self.fail:
            raise OSError("Splunk injoignable")
        self.events.append((index, sourcetype, event))


class Control:
    """Faux soc-responder : enregistre les appels, échoue sur demande."""

    def __init__(self, fail_on=()):
        self.fail_on = set(fail_on)
        self.calls = []

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path in self.fail_on:
            raise OSError(f"{path} injoignable")


def play(control, splunk=None, containment="enabled"):
    return cli.play(
        SCENARIO,
        splunk=splunk or FakeSplunk(),
        admin={},
        lots={"response": True},
        containment=containment,
        run_id="r1",
        control=control,
    )


def test_scenario_is_not_played_when_containment_mode_cannot_be_set(monkeypatch):
    played = []
    monkeypatch.setattr(cli, "run_scenario", lambda *a, **k: played.append(1) or outcome())
    with pytest.raises(RuntimeError, match="mode de confinement"):
        play(Control(fail_on={"/api/v1/mode"}))
    assert played == []


def test_failed_release_is_reported_and_results_are_kept(monkeypatch):
    monkeypatch.setattr(cli, "run_scenario", lambda *a, **k: outcome())
    splunk = FakeSplunk()
    result = play(Control(fail_on={"/api/v1/release"}), splunk=splunk)
    assert "levée des blocages" in result["error"]
    assert result["results"][0]["status"] == "detected"
    assert len(splunk.events) == 1


def test_blocks_are_released_even_when_the_scenario_crashes(monkeypatch):
    def crash(*args, **kwargs):
        raise RuntimeError("Kali injoignable")

    monkeypatch.setattr(cli, "run_scenario", crash)
    control = Control()
    with pytest.raises(RuntimeError, match="Kali"):
        play(control)
    assert ("POST", "/api/v1/release", None) in control.calls


def test_splunk_failure_keeps_measured_results(monkeypatch):
    monkeypatch.setattr(cli, "run_scenario", lambda *a, **k: outcome())
    result = play(Control(), splunk=FakeSplunk(fail=True), containment="dry-run")
    assert "Splunk" in result["error"]
    assert result["results"][0]["status"] == "detected"


def test_campaign_is_archived_even_when_isolation_is_lost(tmp_path, monkeypatch):
    (tmp_path / ".lab" / "secrets").mkdir(parents=True)
    (tmp_path / ".lab" / "secrets" / "splunk_token_runner").write_text("T\n", encoding="utf-8")
    monkeypatch.setattr(cli, "STATE", tmp_path / ".lab")
    monkeypatch.setattr(cli, "REPORTS", tmp_path / "reports")
    monkeypatch.setattr(cli, "lab_context", lambda: ({}, {}))
    monkeypatch.setattr(
        cli, "selected", lambda ids, lots: [dict(SCENARIO, id="S1"), dict(SCENARIO, id="S2")]
    )
    monkeypatch.setattr(cli.interlock, "check", lambda *a, **k: {"isolation_verified": True})
    monkeypatch.setattr(cli, "SplunkClient", lambda *a, **k: FakeSplunk())
    monkeypatch.setattr(cli, "run_scenario", lambda scenario, *a, **k: outcome(scenario["id"]))
    checks = []

    def reverify():
        checks.append(1)
        if len(checks) == 2:
            raise interlock.InterlockError("isolement perdu")

    monkeypatch.setattr(cli, "reverify_isolation", reverify)

    assert cli.attack(["all"], None) == 1
    (run_file,) = (tmp_path / "reports" / "runs").glob("*.json")
    run = json.loads(run_file.read_text(encoding="utf-8"))
    assert [s["id"] for s in run["scenarios"]] == ["S1"]
    assert "isolement perdu" in run["aborted"]
    register = (tmp_path / "reports" / "register.md").read_text(encoding="utf-8")
    assert "Campagne arrêtée" in register
    assert not (tmp_path / ".lab" / "attack.lock").exists()


def test_register_shows_scenario_errors():
    from purple import report

    failed = outcome()
    failed["error"] = "levée des blocages en échec"
    run = {"run_id": "r1", "isolation": {}, "scenarios": [failed]}
    assert "ERREUR : levée des blocages en échec" in report.register_markdown(run)
