"""Installation de Zeek depuis le magasin d'artefacts (lot 2).

La clé de signature du dépôt OBS security:zeek expirait le 2026-12-02 : un
dépôt à clé expirée fait échouer tout « apt update » de la sonde. Les paquets
officiels sont donc épinglés (SHA-256) dans config/artifacts.tsv et le rôle
ne déclare plus jamais ce dépôt.
"""

import re
from pathlib import Path

import yaml

from labconfig import load_artifacts

REPO = Path(__file__).resolve().parents[2]
ROLE = REPO / "ansible" / "roles" / "zeek"
OBS = "https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/"


def zeek_artifacts():
    artifacts = load_artifacts(REPO / "config" / "artifacts.tsv")
    return {k: a for k, a in artifacts.items() if a.relpath.startswith("packages/zeek/")}


def test_zeek_packages_are_pinned_in_the_store():
    zeek = zeek_artifacts()
    assert {"zeek-8.0", "zeek-8.0-core", "zeekctl-8.0"} <= set(zeek)
    assert {a.version for a in zeek.values()} == {"1:8.0.12-0"}
    for a in zeek.values():
        assert a.kind == "package" and a.algo == "sha256"
        assert re.fullmatch(r"[0-9a-f]{64}", a.checksum), a.key
        assert a.url.startswith(OBS) and a.url.endswith(Path(a.relpath).name), a.key


def test_zeek_role_never_declares_the_obs_repository():
    tasks = yaml.safe_load((ROLE / "tasks" / "install.yml").read_text(encoding="utf-8"))
    flat = yaml.safe_dump(tasks)
    assert "zeek-obs.sources.j2" not in flat
    assert "Release.key" not in flat and "zeek_obs_key_url" not in flat
    assert not (ROLE / "templates" / "zeek-obs.sources.j2").exists()


def test_ci_checks_the_obs_key_fingerprint_before_trusting_the_repository():
    # OBS ne garde que la dernière version : une URL épinglée finit en 404.
    # La CI prend donc le dépôt, mais seulement si la clé a la bonne empreinte.
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "F9FA0223B56B116C363737EF5DA57BDD6DD785CA" in ci
    assert "signed-by=" in ci and "trusted.gpg.d" not in ci
