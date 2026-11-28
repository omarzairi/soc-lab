#!/usr/bin/env python3
"""Assemble le lookup Splunk ATT&CK à partir des fragments de chaque composant.

Chaque propriétaire de détections (Suricata, Zeek, Wazuh, leurre, Splunk)
maintient son fragment detections/attack/<source>.csv ; ce script les
valide et les fusionne en un seul fichier trié, utilisé par Splunk (lookup
« attack_mapping ») et par le lanceur purple (couche ATT&CK Navigator).

Utilisation :
  python scripts/tools/build_attack_lookup.py [--check] [dossier_fragments] [fichier_sortie]
  --check : n'écrit rien, échoue si le fichier de sortie n'est pas à jour (CI).
"""

from __future__ import annotations

import csv
import io
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEFAULT_SOURCE = REPO / "detections" / "attack"
DEFAULT_OUTPUT = REPO / "detections/splunk/apps/soc_lab/lookups/attack_mapping.csv"
FIELDS = ["source", "detection_id", "detection_name", "technique_id", "technique_name", "tactic"]
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTICS = {
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
}


def read_fragments(source: Path) -> tuple[list[dict], list[str]]:
    rows, errors = [], []
    for path in sorted(source.glob("*.csv")):
        with path.open(encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames != FIELDS:
                errors.append(f"{path.name} : en-tête attendu « {','.join(FIELDS)} »")
                continue
            for number, row in enumerate(reader, start=2):
                technique = row["technique_id"] or ""
                if not TECHNIQUE.match(technique):
                    errors.append(f"{path.name}:{number} : technique invalide « {technique} »")
                bad = set((row["tactic"] or "").split("|")) - TACTICS
                if bad:
                    errors.append(f"{path.name}:{number} : tactique inconnue {sorted(bad)}")
                rows.append(row)
    return rows, errors


def render(rows: list[dict]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in sorted(rows, key=lambda r: (r["source"], r["detection_id"], r["technique_id"])):
        writer.writerow(row)
    return buffer.getvalue()


def main(argv: list[str]) -> int:
    # Messages en français : UTF-8 quel que soit le terminal (Windows compris).
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    check = "--check" in argv
    args = [a for a in argv if a != "--check"]
    source = Path(args[0]) if args else DEFAULT_SOURCE
    output = Path(args[1]) if len(args) > 1 else DEFAULT_OUTPUT
    rows, errors = read_fragments(source)
    if errors:
        print("Fragments ATT&CK invalides :\n" + "\n".join(errors), file=sys.stderr)
        return 1
    content = render(rows)
    if check:
        current = output.read_text(encoding="utf-8") if output.exists() else ""
        if current != content:
            print(f"{output} n'est pas à jour : relancer build_attack_lookup.py", file=sys.stderr)
            return 1
        return 0
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(content, encoding="utf-8", newline="\n")
    print(f"{len(rows)} correspondances écrites dans {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
