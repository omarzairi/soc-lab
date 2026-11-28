"""Rôles Splunk des comptes de service (rôle splunk, lab_platform/local).

lab_readonly sert au compte svc_grafana : le tableau de bord interroge
« index=_audit action=alert_fired » et chaque panneau lance sa propre
recherche (oneshot) en parallèle, au-delà du quota de 3 du rôle « user ».
"""

import configparser
from pathlib import Path

import jinja2
import yaml

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = (
    REPO / "ansible" / "roles" / "splunk" / "templates" / "lab_platform" / "local"
    / "authorize.conf.j2"
)
SOC = yaml.safe_load(
    (REPO / "ansible" / "inventory" / "group_vars" / "all" / "soc.yml").read_text(encoding="utf-8")
)
GRAFANA_BUILD = REPO / "dashboards" / "grafana" / "build.py"


def roles() -> configparser.ConfigParser:
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)
    text = env.from_string(TEMPLATE.read_text(encoding="utf-8")).render(
        soc_indexes=SOC["soc_indexes"]
    )
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read_string(text)
    return parser


def allowed(role: str) -> set:
    return set(roles()[role]["srchIndexesAllowed"].split(";"))


def test_grafana_role_can_read_every_index_its_dashboard_queries():
    soc = {index["name"] for index in SOC["soc_indexes"]}
    assert "index=_audit" in GRAFANA_BUILD.read_text(encoding="utf-8")
    assert soc | {"_audit"} <= allowed("role_lab_readonly")


def test_grafana_role_stays_out_of_splunk_internal_logs():
    assert "_internal" not in allowed("role_lab_readonly")


def test_grafana_role_can_run_one_search_per_panel_at_once():
    assert int(roles()["role_lab_readonly"]["srchJobsQuota"]) >= 20
