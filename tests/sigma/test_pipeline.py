"""Pipeline Sigma du laboratoire (exécuté seulement si pySigma est installé)."""

import importlib.util
import sys
from pathlib import Path

import pytest

pytest.importorskip("sigma.backends.splunk")
SIGMA = Path(__file__).resolve().parents[2] / "detections" / "sigma"


def load_convert():
    sys.path.insert(0, str(SIGMA / "pipeline"))
    spec = importlib.util.spec_from_file_location("convert", SIGMA / "convert.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_auditd_rules_are_mapped_to_wazuh_fields():
    query = load_convert().convert(SIGMA / "rules" / "lab_shadow_read.yml")
    assert query.startswith('index="hids_wazuh" sourcetype="wazuh:alerts"')
    assert 'data.audit.file.name="/etc/shadow"' in query and "NOT" in query


def test_committed_spl_is_up_to_date():
    assert load_convert().main(["--check"]) == 0
