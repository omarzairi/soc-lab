"""Matrice des flux du rapport, générée depuis config/lab.yml."""

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "tools" / "render_flows.py"


def render() -> str:
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(REPO / "config")],
        capture_output=True,
        text=True,
        check=True,
        encoding="utf-8",
    )
    return result.stdout


def test_renders_cahier_flows_with_expanded_groups():
    text = render()
    assert "| splunk-s2s | wazuh | splunk | 9997/tcp | socmgmt | siem |" in text
    assert "| splunk-s2s | sensor | splunk | 9997/tcp | socmgmt | siem |" in text


def test_host_source_is_named_analyst():
    assert (
        "| analyst-grafana | hôte (analyste) | grafana | 3000/tcp | socmgmt | dashboards |"
        in render()
    )


def test_extension_flows_listed_and_any_ports_readable():
    text = render()
    assert "| honeypot | kali | decoy | 22,23/tcp | monitored | deception |" in text
    assert "| monitored-services | kali | target | tous | monitored | platform |" in text


def test_committed_flow_document_is_up_to_date():
    committed = (REPO / "docs" / "fr" / "flux.md").read_text(encoding="utf-8")
    assert committed == render()
