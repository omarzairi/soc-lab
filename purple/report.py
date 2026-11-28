"""Registre des tests (livrable L4) et couche ATT&CK Navigator."""

from __future__ import annotations

import csv
import io
from collections import defaultdict

COLORS = {"detected": "#4caf50", "partial": "#ff9800", "missed": "#f44336"}
CSV_FIELDS = [
    "run_id",
    "scenario",
    "technique",
    "detection",
    "source",
    "status",
    "detection_delay_s",
    "ingestion_lag_s",
    "start",
]


def _per_tool(results: list[dict]) -> str:
    """« outil : détectées/attendues » pour chaque outil (colonne du cahier)."""
    counts: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for result in results:
        counts[result["source"]][1] += 1
        counts[result["source"]][0] += result["status"] == "detected"
    return ", ".join(f"{tool} : {ok}/{total}" for tool, (ok, total) in sorted(counts.items()))


def _first_delay(results: list[dict]) -> str:
    delays = [r["detection_delay_s"] for r in results if r["detection_delay_s"] is not None]
    return f"{min(delays):.1f} s" if delays else "non détecté"


def register_markdown(run: dict, annotations: dict | None = None) -> str:
    annotations = annotations or {}
    iso = run["isolation"]
    lines = [
        "# Registre des tests d'attaque (livrable L4)",
        "",
        f"- Campagne : `{run['run_id']}`",
        f"- Isolement vérifié : {'oui' if iso.get('isolation_verified') else 'NON'} "
        f"(preuve du {iso.get('isolation_timestamp', '?')}) — Isolement vérifié avant toute attaque",
        f"- Instantané préalable : `{iso.get('snapshot', '?')}`",
        *([f"- **Campagne arrêtée** : {run['aborted']}"] if run.get("aborted") else []),
        "",
        "| Scénario | Technique | Commande | Début | Alertes par outil | Délai de détection | Remarques | Corrections |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for scenario in run["scenarios"]:
        note = annotations.get(scenario["id"], {})
        command = scenario["commands"][0].replace("|", "\\|") if scenario["commands"] else ""
        remarks = note.get("remarques", "")
        if scenario.get("false_positives"):
            remarks = (
                remarks + " ; faux positifs : " + ", ".join(scenario["false_positives"])
            ).strip(" ;")
        if scenario.get("error"):
            remarks = (remarks + " ; ERREUR : " + scenario["error"].replace("|", "\\|")).strip(" ;")
        lines.append(
            f"| {scenario['id']} {scenario['name']} | {', '.join(scenario['techniques'])} | `{command}` "
            f"| {scenario['start']} | {_per_tool(scenario['results'])} | {_first_delay(scenario['results'])} "
            f"| {remarks} | {note.get('corrections', '')} |"
        )
    lines += [
        "",
        "## Détail des détections",
        "",
        "| Scénario | Détection | Outil | Statut | Délai (s) | Latence d'ingestion (s) |",
        "|---|---|---|---|---|---|",
    ]
    for scenario in run["scenarios"]:
        for r in scenario["results"]:
            lines.append(
                f"| {scenario['id']} | {r['detection']} | {r['source']} | {r['status']} "
                f"| {r['detection_delay_s'] if r['detection_delay_s'] is not None else '—'} "
                f"| {r['ingestion_lag_s'] if r['ingestion_lag_s'] is not None else '—'} |"
            )
    return "\n".join(lines) + "\n"


def register_csv(run: dict) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for scenario in run["scenarios"]:
        for r in scenario["results"]:
            writer.writerow(
                {
                    "run_id": run["run_id"],
                    "scenario": scenario["id"],
                    "technique": r["technique_id"],
                    "detection": r["detection"],
                    "source": r["source"],
                    "status": r["status"],
                    "detection_delay_s": r["detection_delay_s"],
                    "ingestion_lag_s": r["ingestion_lag_s"],
                    "start": scenario["start"],
                }
            )
    return buffer.getvalue()


def navigator_layer(run: dict) -> dict:
    """Couche ATT&CK Navigator (ATT&CK v20, format 4.5) : vert, orange, rouge."""
    statuses: dict[str, list[str]] = defaultdict(list)
    for scenario in run["scenarios"]:
        for r in scenario["results"]:
            statuses[r["technique_id"]].append(r["status"])
    techniques = []
    for technique, values in sorted(statuses.items()):
        overall = (
            "detected"
            if all(v == "detected" for v in values)
            else ("missed" if all(v == "missed" for v in values) else "partial")
        )
        techniques.append(
            {
                "techniqueID": technique,
                "color": COLORS[overall],
                "comment": overall,
                "score": {"detected": 100, "partial": 50, "missed": 0}[overall],
                "enabled": True,
            }
        )
    return {
        "name": f"SOC lab - campagne {run['run_id']}",
        "versions": {"attack": "20", "navigator": "5.3.2", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Couverture mesurée par le lanceur purple du laboratoire SOC",
        "techniques": techniques,
        "legendItems": [
            {"label": "détectée", "color": COLORS["detected"]},
            {"label": "partielle", "color": COLORS["partial"]},
            {"label": "manquée", "color": COLORS["missed"]},
        ],
    }
