#!/usr/bin/env python3
"""Lecture des résultats attendus et comparaison avec les journaux produits.

Utilisé par detections/tests/suricata/run.sh et detections/tests/zeek/run.sh.
Bibliothèque standard uniquement (aucun module à installer en CI).

Format des fichiers expected.yml (sous-ensemble de YAML, une ligne par pcap) :
    port_scan.pcap: [1000001]                 # Suricata : SID attendus
    port_scan.pcap: ["SOCLab::Port_Scan"]     # Zeek : notices attendues
    benign_browsing.pcap: []                  # aucune détection (faux positifs)

La comparaison est EXACTE : une détection attendue absente (raté) comme une
détection en trop (faux positif) font échouer le test.

Commandes :
    expected.py list <expected.yml>
    expected.py check suricata <expected.yml> <dossier>   # <dossier>/<pcap>/eve.json
    expected.py check zeek <expected.yml> <dossier>       # <dossier>/<pcap>/notice.log
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

LINE = re.compile(r"^\s*([\w.-]+\.pcap)\s*:\s*\[([^\]]*)\]\s*(?:#.*)?$")


def load(path: Path) -> dict[str, set[str]]:
    """Retourne {pcap: {détections attendues}} ; ignore commentaires et lignes vides."""
    result: dict[str, set[str]] = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        match = LINE.match(raw)
        if not match:
            raise SystemExit(f"{path}:{number}: ligne illisible : {raw!r}")
        items = {item.strip().strip("\"'") for item in match.group(2).split(",")}
        result[match.group(1)] = {item for item in items if item}
    return result


def suricata_alerts(directory: Path) -> set[str]:
    """SID des alertes de eve.json (règles locales 1000000-1999999 seulement)."""
    found: set[str] = set()
    eve = directory / "eve.json"
    if not eve.exists():
        return found
    for line in eve.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        if event.get("event_type") == "alert":
            sid = int(event["alert"]["signature_id"])
            if 1000000 <= sid <= 1999999:
                found.add(str(sid))
    return found


def zeek_notices(directory: Path) -> set[str]:
    """Notices du module SOCLab dans notice.log (format JSON)."""
    found: set[str] = set()
    notice_log = directory / "notice.log"
    if not notice_log.exists():
        return found
    for line in notice_log.read_text(encoding="utf-8").splitlines():
        if line.startswith("{"):
            note = json.loads(line).get("note", "")
            if note.startswith("SOCLab::"):
                found.add(note)
    return found


def check(engine: str, expected_file: Path, workdir: Path) -> int:
    reader = suricata_alerts if engine == "suricata" else zeek_notices
    failures = 0
    for pcap, wanted in sorted(load(expected_file).items()):
        got = reader(workdir / pcap)
        missing, extra = wanted - got, got - wanted
        status = "OK " if not missing and not extra else "ÉCHEC"
        detail = ""
        if missing:
            detail += f" manquantes={sorted(missing)}"
        if extra:
            detail += f" en trop={sorted(extra)}"
        print(f"[{status}] {pcap:24} attendues={sorted(wanted)} obtenues={sorted(got)}{detail}")
        failures += bool(missing or extra)
    print(f"{failures} pcap(s) en échec." if failures else "Toutes les détections attendues.")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "list":
        print("\n".join(sorted(load(Path(argv[1])))))
        return 0
    if len(argv) == 4 and argv[0] == "check" and argv[1] in ("suricata", "zeek"):
        return check(argv[1], Path(argv[2]), Path(argv[3]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
