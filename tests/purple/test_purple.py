"""Lanceur purple : verrou de sécurité, scénarios, mesures et rapports."""

import csv
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from purple import interlock, report, scenarios
from purple.runner import measure
from purple.splunk import SplunkClient

REPO = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 11, 28, 9, 0, 0, tzinfo=UTC)


def write_json(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# --- verrou de sécurité -------------------------------------------------------


def test_interlock_accepts_fresh_verified_proof_and_recent_snapshot(tmp_path):
    iso_file = write_json(
        tmp_path / "latest.json", {"verified": True, "timestamp": iso(NOW - timedelta(minutes=2))}
    )
    snap = write_json(
        tmp_path / "pre-attack.json",
        {"name": "pre-attack", "created": iso(NOW - timedelta(hours=1))},
    )
    proof = interlock.check(iso_file, snap, now=NOW)
    assert proof["isolation_verified"] is True and proof["snapshot"] == "pre-attack"


@pytest.mark.parametrize(
    "isolation, message",
    [
        (None, "preuve d'isolement absente"),
        ({"verified": False, "timestamp": iso(NOW)}, "non vérifié"),
        ({"verified": True, "timestamp": iso(NOW - timedelta(minutes=30))}, "trop ancienne"),
    ],
)
def test_interlock_refuses_missing_unverified_or_stale_isolation(tmp_path, isolation, message):
    iso_file = tmp_path / "latest.json"
    if isolation is not None:
        write_json(iso_file, isolation)
    snap = write_json(tmp_path / "pre-attack.json", {"name": "pre-attack", "created": iso(NOW)})
    with pytest.raises(interlock.InterlockError, match=message):
        interlock.check(iso_file, snap, now=NOW)


def test_interlock_refuses_old_or_missing_snapshot(tmp_path):
    iso_file = write_json(tmp_path / "latest.json", {"verified": True, "timestamp": iso(NOW)})
    with pytest.raises(interlock.InterlockError, match="instantané"):
        interlock.check(iso_file, tmp_path / "absent.json", now=NOW)
    old = write_json(
        tmp_path / "old.json", {"name": "pre-attack", "created": iso(NOW - timedelta(hours=13))}
    )
    with pytest.raises(interlock.InterlockError, match="instantané"):
        interlock.check(iso_file, old, now=NOW)


def test_attack_lock_is_removed_even_on_error(tmp_path):
    lock = tmp_path / "attack.lock"
    with pytest.raises(RuntimeError), interlock.attack_lock(lock):
        assert lock.exists()
        raise RuntimeError("échec simulé")
    assert not lock.exists()


def test_attack_lock_refuses_concurrent_campaign(tmp_path):
    lock = tmp_path / "attack.lock"
    lock.write_text("autre campagne")
    with (
        pytest.raises(interlock.InterlockError, match="déjà en cours"),
        interlock.attack_lock(lock),
    ):
        pass


# --- scénarios ------------------------------------------------------------------


def test_repository_scenarios_are_valid_and_cover_s1_to_s5():
    loaded = scenarios.load_all(REPO / "purple" / "scenarios")
    ids = {s["id"] for s in loaded}
    assert {"benign", "S1", "S2", "S3", "S4", "S5"} <= ids
    for scenario in loaded:
        assert scenarios.validate(scenario) == [], scenario["id"]


def detection_ids(search: str, field: str) -> list[str]:
    """Identifiants cités par une recherche : « champ=valeur » ou « champ IN (…) »."""
    ids = re.findall(rf'\b{field}="?([\w:.]+)', search)
    for group in re.findall(rf"\b{field} IN \(([^)]*)\)", search):
        ids += [value.strip().strip('"') for value in group.split(",")]
    return ids


def test_scenario_techniques_match_the_attack_mapping():
    # Le registre et la couche ATT&CK créditent chaque détection attendue à
    # SA technique (champ technique, sinon la première du scénario, comme
    # purple/runner.py). Elle doit être celle de detections/attack/*.csv pour
    # chaque règle citée, et chaque technique jouée doit être mesurée.
    mapping: dict[tuple[str, str], set[str]] = {}
    for path in sorted((REPO / "detections" / "attack").glob("*.csv")):
        for row in csv.DictReader(path.open(encoding="utf-8")):
            mapping.setdefault((row["source"], row["detection_id"]), set()).add(row["technique_id"])
    fields = {"suricata": "signature_id", "wazuh": "rule_id", "zeek": "note", "cowrie": "eventid"}
    errors = []
    for scenario in scenarios.load_all(REPO / "purple" / "scenarios"):
        credited = set()
        for expected in scenario["expected"]:
            technique = expected.get("technique") or scenario["techniques"][0]
            credited.add(technique)
            field = fields.get(expected["source"])
            for detection in detection_ids(expected["search"], field) if field else []:
                known = mapping.get((expected["source"], detection), set())
                if technique not in known:
                    errors.append(f"{scenario['id']} : {detection} relève de {known}, pas {technique}")
        if scenario["expected"]:
            for technique in set(scenario["techniques"]) ^ credited:
                errors.append(f"{scenario['id']} : {technique} jouée ou créditée sans l'autre")
    assert not errors


def test_x6_clears_its_log_with_a_call_that_log_tamper_audits():
    # Règles auditd log_tamper : truncate(2), openat avec O_TRUNC, unlink et
    # rename sous /var/log. GNU truncate ouvre SANS O_TRUNC puis appelle
    # ftruncate(2) sur le descripteur : invisible. Une redirection « > » (ou
    # tee sans -a) ouvre avec O_TRUNC. La préparation ne doit pas le faire :
    # elle déclencherait seule 100110 et le scénario passerait sans que
    # l'effacement lui-même soit vu.
    x6 = next(s for s in scenarios.load_all(REPO / "purple" / "scenarios") if s["id"] == "X6")
    *setup, clear = [part for step in x6["steps"] for part in step["run"].split("&&")]
    o_trunc = re.compile(r"(?<!>)>(?!>)\s*/var/log/|\btee\s+(?!-a\b)(?:\S+\s+)*?/var/log/")
    assert not [part for part in setup if o_trunc.search(part)]
    assert o_trunc.search(clear) and not re.search(r"\btruncate\b", clear)


def test_validation_rejects_targets_outside_the_monitored_network():
    scenario = {
        "id": "bad",
        "name": "x",
        "techniques": ["T1046"],
        "steps": [{"on": "kali", "run": "nmap -sS 8.8.8.8"}],
        "expected": [
            {"name": "n", "source": "suricata", "search": "index=nids_suricata", "min_count": 1}
        ],
    }
    errors = scenarios.validate(scenario)
    assert any("8.8.8.8" in e for e in errors)


def test_validation_rejects_unknown_host_and_unbounded_flood():
    scenario = {
        "id": "bad",
        "name": "x",
        "techniques": ["T1498.001"],
        "steps": [
            {"on": "splunk", "run": "true"},
            {"on": "kali", "run": "hping3 --flood 192.168.10.20"},
        ],
        "expected": [],
    }
    errors = scenarios.validate(scenario)
    assert any("splunk" in e for e in errors) and any("flood" in e for e in errors)


# --- mesures -------------------------------------------------------------------


class FakeSplunk:
    def __init__(self, rows):
        self.rows = rows
        self.calls = []

    def oneshot(self, search, earliest, latest="now"):
        self.calls.append((search, earliest))
        return self.rows


def test_measure_computes_delay_and_ingestion_lag():
    t0 = 1_764_320_000.0
    fake = FakeSplunk([{"count": "3", "first_time": str(t0 + 12.5), "lag": "2.25"}])
    expected = {
        "name": "Wazuh 100100",
        "source": "wazuh",
        "search": "index=hids_wazuh rule_id=100100",
        "min_count": 1,
    }
    result = measure(fake, expected, t0, timeout_s=0, poll_s=0)
    assert result["status"] == "detected"
    assert result["detection_delay_s"] == 12.5 and result["ingestion_lag_s"] == 2.25
    assert fake.calls[0][1] == t0
    assert "| stats count min(_time) as first_time" in fake.calls[0][0]


def test_measure_reports_partial_and_missed():
    t0 = 1_764_320_000.0
    partial = measure(
        FakeSplunk([{"count": "1", "first_time": str(t0 + 5), "lag": "1"}]),
        {"name": "n", "source": "zeek", "search": "x", "min_count": 3},
        t0,
        timeout_s=0,
        poll_s=0,
    )
    missed = measure(
        FakeSplunk([{"count": "0"}]),
        {"name": "n", "source": "zeek", "search": "x", "min_count": 1},
        t0,
        timeout_s=0,
        poll_s=0,
    )
    assert partial["status"] == "partial" and missed["status"] == "missed"
    assert missed["detection_delay_s"] is None


# --- rapports ------------------------------------------------------------------


RUN = {
    "run_id": "20261128T090000Z",
    "isolation": {
        "isolation_verified": True,
        "isolation_timestamp": "2026-11-28T08:58:00Z",
        "snapshot": "pre-attack",
    },
    "scenarios": [
        {
            "id": "S1",
            "name": "Scan",
            "techniques": ["T1046"],
            "commands": ["nmap -sS 192.168.10.20"],
            "start": "2026-11-28T09:00:00Z",
            "false_positives": [],
            "results": [
                {
                    "detection": "Suricata 1000001",
                    "source": "suricata",
                    "technique_id": "T1046",
                    "status": "detected",
                    "detection_delay_s": 4.0,
                    "ingestion_lag_s": 1.5,
                },
                {
                    "detection": "Zeek Port_Scan",
                    "source": "zeek",
                    "technique_id": "T1046",
                    "status": "missed",
                    "detection_delay_s": None,
                    "ingestion_lag_s": None,
                },
            ],
        },
    ],
}


def test_register_markdown_and_csv_contain_cahier_columns():
    markdown = report.register_markdown(
        RUN, annotations={"S1": {"remarques": "OK", "corrections": "aucune"}}
    )
    assert (
        "| Scénario | Technique | Commande | Début | Alertes par outil | Délai de détection | Remarques | Corrections |"
        in markdown
    )
    assert "suricata : 1/1" in markdown and "zeek : 0/1" in markdown
    assert "Isolement vérifié" in markdown
    csv_text = report.register_csv(RUN)
    assert csv_text.splitlines()[0].startswith("run_id,scenario,technique,detection,source,status")


def test_navigator_layer_format_and_colors():
    layer = report.navigator_layer(RUN)
    assert layer["versions"] == {"attack": "20", "navigator": "5.3.2", "layer": "4.5"}
    assert layer["domain"] == "enterprise-attack"
    technique = layer["techniques"][0]
    assert technique["techniqueID"] == "T1046"
    assert technique["color"] == report.COLORS["partial"]


# --- client Splunk --------------------------------------------------------------


def test_splunk_client_builds_oneshot_request(monkeypatch):
    captured = {}

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{"results": [{"count": "2"}]}'

    def fake_urlopen(request, context=None, timeout=None):
        captured["url"] = request.full_url
        captured["auth"] = request.get_header("Authorization")
        captured["body"] = request.data.decode()
        return Response()

    monkeypatch.setattr("purple.splunk.urllib.request.urlopen", fake_urlopen)
    client = SplunkClient("https://splunk.socmgmt:8089", "TOKEN", cafile=None)
    rows = client.oneshot("search index=purple", earliest=1764320000.0)
    assert rows == [{"count": "2"}]
    assert captured["url"] == "https://splunk.socmgmt:8089/services/search/jobs"
    assert captured["auth"] == "Bearer TOKEN"
    assert (
        "exec_mode=oneshot" in captured["body"] and "earliest_time=1764320000.0" in captured["body"]
    )


# --- correctifs de la revue de sécurité ------------------------------------------


def _step(command, on="kali"):
    return {
        "id": "t",
        "name": "t",
        "techniques": ["T1046"],
        "expected": [],
        "steps": [{"on": on, "run": command}],
    }


@pytest.mark.parametrize(
    "command",
    [
        "nmap 192.168.10.0/16",
        "nmap 192.168.10-20.1",
        "curl http://example.com/x",
        "ping 192.168.10.1",
        "hping3 -S -p 80 192.168.10.20",
        "hping3 -S -c 10 --faster 192.168.10.20",
        "hping3 -S -c 10 -i u100 192.168.10.20",
        "nmap --min-rate 50000 192.168.10.20",
        "while true; do curl -s http://192.168.10.20/; done",
    ],
)
def test_validation_rejects_unsafe_targets_and_unbounded_traffic(command):
    assert scenarios.validate(_step(command)) != []


def test_validation_accepts_lab_targets_and_bounded_flood():
    ok = _step("sudo timeout 45 hping3 -S -p 80 -i u100000 -c 300 192.168.10.20")
    assert scenarios.validate(ok) == []
    assert (
        scenarios.validate(_step("wget -O /tmp/x http://192.168.10.10:8080/x", on="target")) == []
    )


def test_interlock_rejects_proof_dated_in_the_future(tmp_path):
    iso_file = write_json(
        tmp_path / "latest.json", {"verified": True, "timestamp": iso(NOW + timedelta(hours=1))}
    )
    snap = write_json(tmp_path / "pre-attack.json", {"name": "pre-attack", "created": iso(NOW)})
    with pytest.raises(interlock.InterlockError, match="futur"):
        interlock.check(iso_file, snap, now=NOW)


def test_campaign_reverifies_before_each_scenario_and_survives_errors():
    from purple.campaign import run_campaign

    calls = []

    def reverify():
        calls.append("verify")
        if calls.count("verify") == 3:
            raise interlock.InterlockError("isolement perdu")

    def run_one(scenario):
        calls.append(scenario["id"])
        if scenario["id"] == "B":
            raise RuntimeError("Splunk injoignable")
        return {"id": scenario["id"], "results": []}

    plan = [{"id": "A"}, {"id": "B"}, {"id": "C"}, {"id": "D"}]
    outcomes, aborted = run_campaign(plan, run_one, reverify)
    assert calls == ["verify", "A", "verify", "B", "verify"]
    assert [o["id"] for o in outcomes] == ["A", "B"]
    assert "Splunk injoignable" in outcomes[1]["error"]
    assert "isolement perdu" in aborted
