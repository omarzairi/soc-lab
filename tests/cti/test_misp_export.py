"""Exports MISP → Zeek, Splunk, Suricata (lot 9)."""

import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "ansible" / "roles" / "misp_export" / "files" / "misp_export.py"
ATTRIBUTES = [
    {
        "value": "192.168.10.10",
        "type": "ip-src",
        "event_id": "7",
        "category": "Network activity",
        "comment": "attaquant",
    },
    {
        "value": "c2.lab-campaign.example",
        "type": "domain",
        "event_id": "7",
        "category": "Network activity",
        "comment": "",
    },
    {
        "value": "a" * 64,
        "type": "sha256",
        "event_id": "7",
        "category": "Payload delivery",
        "comment": "lab-implant.sh",
    },
    {
        "value": "sqlmap/1.8",
        "type": "user-agent",
        "event_id": "7",
        "category": "Network activity",
        "comment": "outil",
    },
    {"value": "x", "type": "yara", "event_id": "7", "category": "Artifacts", "comment": ""},
]


def module():
    spec = importlib.util.spec_from_file_location("misp_export", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_zeek_intel_format_and_type_mapping():
    text = module().zeek_intel(ATTRIBUTES)
    lines = text.splitlines()
    assert lines[0] == "#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc"
    assert "192.168.10.10\tIntel::ADDR\tMISP e7\tattaquant" in lines
    assert "c2.lab-campaign.example\tIntel::DOMAIN\tMISP e7\t-" in lines
    assert any(line.startswith("a" * 64 + "\tIntel::FILE_HASH") for line in lines)
    assert not any(line.startswith("x\t") for line in lines)  # type sans équivalent Zeek


def test_splunk_lookup_csv():
    text = module().splunk_csv(ATTRIBUTES)
    assert text.splitlines()[0] == "ioc,type,event_id,category,comment"
    assert "192.168.10.10,ip-src,7,Network activity,attaquant" in text
    assert "sqlmap/1.8,user-agent,7,Network activity,outil" in text


def test_failed_fetch_keeps_previous_file(tmp_path, monkeypatch):
    mod = module()
    target = tmp_path / "misp.intel"
    target.write_text("ancien contenu\n", encoding="utf-8")
    key = tmp_path / "key"
    key.write_text("K" * 40, encoding="utf-8")

    def boom(*args, **kwargs):
        raise OSError("MISP injoignable")

    monkeypatch.setattr(mod, "fetch", boom)
    code = mod.main(
        ["zeek", "--url", "https://misp.socmgmt", "--key-file", str(key), "--out", str(target)]
    )
    assert code == 1
    assert target.read_text(encoding="utf-8") == "ancien contenu\n"


def test_atomic_write_replaces_content(tmp_path):
    target = tmp_path / "out.csv"
    module().atomic_write(target, "nouveau\n", mode=0o644)
    assert target.read_text(encoding="utf-8") == "nouveau\n"
    assert not list(tmp_path.glob("*.tmp"))
