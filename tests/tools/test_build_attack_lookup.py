"""Assemblage du lookup ATT&CK à partir des fragments de chaque propriétaire."""

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "tools" / "build_attack_lookup.py"
HEADER = "source,detection_id,detection_name,technique_id,technique_name,tactic"


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, encoding="utf-8"
    )


def write(path: Path, rows: list[str]) -> None:
    path.write_text("\n".join([HEADER, *rows]) + "\n", encoding="utf-8")


def test_merges_fragments_sorted_with_single_header(tmp_path):
    src = tmp_path / "attack"
    src.mkdir()
    write(
        src / "zeek.csv", ["zeek,SOCLab::Port_Scan,Scan,T1046,Network Service Discovery,discovery"]
    )
    write(
        src / "suricata.csv",
        ["suricata,1000001,Scan SYN,T1046,Network Service Discovery,discovery"],
    )
    out = tmp_path / "attack_mapping.csv"
    assert run(str(src), str(out)).returncode == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines[0] == HEADER
    assert lines[1].startswith("suricata,1000001")
    assert lines[2].startswith("zeek,SOCLab::Port_Scan")


def test_rejects_bad_header_and_bad_technique(tmp_path):
    src = tmp_path / "attack"
    src.mkdir()
    (src / "bad.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    result = run(str(src), str(tmp_path / "out.csv"))
    assert result.returncode == 1
    assert "bad.csv" in result.stderr
    (src / "bad.csv").write_text(HEADER + "\nwazuh,100100,X,TXXXX,Y,discovery\n", encoding="utf-8")
    assert "TXXXX" in run(str(src), str(tmp_path / "out.csv")).stderr


def test_check_mode_detects_stale_output(tmp_path):
    src = tmp_path / "attack"
    src.mkdir()
    write(
        src / "suricata.csv",
        ["suricata,1000001,Scan SYN,T1046,Network Service Discovery,discovery"],
    )
    out = tmp_path / "attack_mapping.csv"
    out.write_text(HEADER + "\n", encoding="utf-8")
    assert run("--check", str(src), str(out)).returncode == 1
    run(str(src), str(out))
    assert run("--check", str(src), str(out)).returncode == 0
