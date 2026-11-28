"""Tableaux de bord Grafana : à jour avec le générateur et conformes au cahier (lot 5)."""

import importlib.util
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DIR = REPO / "dashboards" / "grafana"
BASELINE = ["soc-overview", "soc-nids", "soc-hids"]
INDEXES = {
    "nids_suricata",
    "nids_zeek",
    "hids_wazuh",
    "deception",
    "cti",
    "soar",
    "purple",
    "soc_risk",
    "_audit",
}


def load_build():
    spec = importlib.util.spec_from_file_location("build", DIR / "build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def dashboards() -> dict[str, dict]:
    return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(DIR.glob("*.json"))}


def test_committed_json_matches_generator():
    build = load_build()
    for uid, dash in build.build().items():
        assert (DIR / f"{uid}.json").read_text(encoding="utf-8") == build.render(dash), uid


def test_uids_unique_and_six_dashboards():
    uids = [d["uid"] for d in dashboards().values()]
    assert len(uids) == len(set(uids)) == 6


def test_baseline_has_at_least_12_panels_with_variables_and_refresh():
    all_dash = dashboards()
    assert sum(len(all_dash[uid]["panels"]) for uid in BASELINE) >= 12
    for uid in BASELINE:
        names = {v["name"] for v in all_dash[uid]["templating"]["list"]}
        assert {"src", "severity", "agent"} <= names
        assert all_dash[uid]["refresh"] == "30s"


def test_every_panel_queries_splunk_through_infinity_within_time_range():
    for dash in dashboards().values():
        for panel in dash["panels"]:
            target = panel["targets"][0]
            assert target["datasource"]["uid"] == "splunk-infinity"
            form = {f["key"]: f["value"] for f in target["url_options"]["body_form"]}
            assert form["exec_mode"] == "oneshot" and "__from" in form["earliest_time"]
            indexes = set(re.findall(r"index=([\w]+)", form["search"]))
            assert indexes <= INDEXES, (panel["title"], indexes - INDEXES)


def test_risk_panel_counts_tactics_and_techniques_like_soc_cor_02():
    # soc_risk.tactic peut valoir « initial-access|persistence|… » : dc(tactic)
    # compterait la chaîne entière comme UNE tactique. Le panneau reprend le
    # découpage et les critères de la corrélation SOC-COR-02.
    conf = (REPO / "detections/splunk/apps/soc_lab/default/savedsearches.conf").read_text(
        encoding="utf-8"
    )
    cor02 = conf.split("[SOC-COR-02 Score de risque]", 1)[1].split("\n[", 1)[0]
    tactic_count = re.search(r"tactic_list=(mvdedup\(split\(mvjoin\(tactic_raw, \"\|\"\), \"\|\"\)\))", cor02)
    assert tactic_count and "dc(technique_id)" in cor02
    panels = [
        p
        for p in dashboards()["soc-overview"]["panels"]
        if "index=soc_risk" in p["targets"][0]["url_options"]["body_form"][0]["value"]
    ]
    assert panels
    for panel in panels:
        search = panel["targets"][0]["url_options"]["body_form"][0]["value"]
        assert "dc(tactic)" not in search, panel["title"]
        assert tactic_count.group(1) in search and "dc(technique_id)" in search, panel["title"]
