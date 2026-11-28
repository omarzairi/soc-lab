"""Script de réponse active lab-block (lot 7) : garde-fous de l'entrée.

Le script tourne en root sur les agents. Une adresse à zéros initiaux
(« 192.168.020.5 ») était lue en octal par bash et échappait au contrôle des
réseaux protégés ; une durée énorme débordait l'arithmétique ; l'entrée brute
était écrite dans le journal. On exécute le vrai modèle rendu, avec de faux
« nft » et « jq ».
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import jinja2
import pytest

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = REPO / "ansible" / "roles" / "wazuh_agent" / "templates" / "lab-block.sh.j2"
BASH = os.environ.get("LAB_TEST_BASH") or shutil.which("bash")

# Faux jq : seulement les expressions du script, « .parameters.extra_args[i] // défaut ».
FAKE_JQ = """import json, re, sys
expr = sys.argv[-1]
m = re.fullmatch(r'\\.parameters\\.extra_args\\[(\\d+)\\] // (empty|"[^"]*")', expr)
args = json.loads(sys.stdin.read() or "{}").get("parameters", {}).get("extra_args", [])
i = int(m.group(1))
if i < len(args):
    sys.stdout.write(str(args[i]) + "\\n")
elif m.group(2) != "empty":
    sys.stdout.write(m.group(2).strip('"') + "\\n")
"""

pytestmark = pytest.mark.skipif(not BASH, reason="bash requis")


def posix(path) -> str:
    """Chemin lisible par bash (Git Bash sous Windows : /c/...)."""
    text = Path(path).as_posix()
    return "/" + text.replace(":", "", 1) if os.name == "nt" else text


@pytest.fixture
def run(tmp_path):
    stubs = tmp_path / "bin"
    stubs.mkdir()
    # Faux jq exécuté par l'interpréteur des tests (pas de python3 garanti dans bash).
    (stubs / "jq").write_bytes(f"#!{posix(sys.executable)}\n{FAKE_JQ}".encode())
    (stubs / "nft").write_bytes(f'#!/usr/bin/env bash\necho "$*" >> "{tmp_path.as_posix()}/nft-calls"\n'.encode())
    for stub in stubs.iterdir():
        stub.chmod(0o755)
    log = tmp_path / "ar.log"
    script = jinja2.Template(TEMPLATE.read_text(encoding="utf-8")).render(
        wazuh_agent_protected_networks=["192.168.20.0/24", "192.168.99.0/24"]
    )
    script = script.replace("/var/ossec/logs/active-responses.log", log.as_posix())
    path = tmp_path / "lab-block"
    path.write_bytes(script.encode())

    def call(*extra_args):
        message = json.dumps({"parameters": {"extra_args": list(extra_args)}}) + "\n"
        env = {**os.environ, "PATH": f"{stubs.as_posix()}:{os.environ.get('PATH', '')}"}
        if os.name == "nt":
            env["PATH"] = f"{posix(stubs)}:/usr/bin:/bin"
        done = subprocess.run(
            [BASH, path.as_posix()], input=message.encode(), env=env, capture_output=True
        )
        calls = tmp_path / "nft-calls"
        return (
            done.returncode,
            calls.read_text() if calls.exists() else "",
            log.read_text(encoding="utf-8") if log.exists() else "",
        )

    return call


def test_valid_address_is_blocked_with_its_ttl(run):
    rc, nft, _ = run("add", "192.168.10.10", "300")
    assert rc == 0
    assert "add element inet lab_block blocked { 192.168.10.10 timeout 300s }" in nft


@pytest.mark.parametrize("ip", ["192.168.020.5", "192.168.099.5", "010.0.0.1", "192.168.10.08"])
def test_leading_zeros_are_refused(run, ip):
    rc, nft, _ = run("add", ip, "300")
    assert rc != 0 and nft == ""


def test_protected_network_is_refused(run):
    rc, nft, _ = run("add", "192.168.20.30", "300")
    assert rc != 0 and nft == ""


@pytest.mark.parametrize("ttl", ["99999999999999999999", "18446744073709551916", "0", "86401"])
def test_out_of_range_ttl_is_refused(run, ttl):
    rc, nft, _ = run("add", "192.168.10.10", ttl)
    assert rc != 0 and nft == ""


def test_raw_input_never_reaches_the_log(run):
    rc, nft, log = run("add", "1.2.3.4\n2026/01/01 00:00:00 lab-block: blocage de 9.9.9.9", "300")
    assert rc != 0 and nft == ""
    # Une seule ligne, et la fausse ligne n'apparaît pas telle quelle.
    assert len(log.splitlines()) == 1
    assert "lab-block: blocage de 9.9.9.9" not in log
