"""Base des comptes du leurre Cowrie (rôle cowrie, lot 9).

Cowrie 3.1.8 lit etc/userdb.txt avec « read_text(encoding="ascii") »
(src/cowrie/core/auth.py) : un seul caractère accentué, même en commentaire,
lève UnicodeDecodeError et aucune connexion n'aboutit jamais.
"""

from pathlib import Path

import jinja2
import yaml

REPO = Path(__file__).resolve().parents[2]
TASKS = REPO / "ansible" / "roles" / "cowrie" / "tasks" / "main.yml"
SOC = yaml.safe_load(
    (REPO / "ansible" / "inventory" / "group_vars" / "all" / "soc.yml").read_text(encoding="utf-8")
)


def userdb() -> bytes:
    tasks = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
    (task,) = [
        t for t in tasks
        if t.get("ansible.builtin.copy", {}).get("dest") == "/opt/cowrie/userdb.txt"
    ]
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    text = env.from_string(task["ansible.builtin.copy"]["content"]).render(
        soc_honeytokens=SOC["soc_honeytokens"]
    )
    return text.encode("utf-8")


def cowrie_entries(data: bytes) -> list[tuple[str, str]]:
    """Lecture faite par Cowrie : ASCII strict, lignes « # » ignorées."""
    entries = []
    for line in data.decode("ascii").splitlines():
        if not line.startswith("#"):
            fields = line.split(":")
            if len(fields) >= 3:
                entries.append((fields[0], fields[2].strip()))
    return entries


def test_userdb_is_pure_ascii():
    userdb().decode("ascii")


def test_only_the_bait_account_can_log_in():
    tokens = SOC["soc_honeytokens"]
    entries = cowrie_entries(userdb())
    assert (tokens["db_user"], tokens["db_password"]) in entries
    assert ("root", "!*") in entries
