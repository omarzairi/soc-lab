"""Exécution d'un scénario et mesure de chaque détection attendue.

Pour chaque scénario : t0 est pris sur l'horloge du CONTRÔLEUR (référence de
temps de tout le laboratoire, chrony), les étapes sont exécutées par SSH sur
le réseau d'administration, puis Splunk est interrogé jusqu'à ce que chaque
détection attendue apparaisse (ou que le délai expire).
  délai de détection = premier événement correspondant (_time) − t0
  latence d'ingestion = moyenne de (_indextime − _time)
"""

from __future__ import annotations

import subprocess
import time
from datetime import UTC, datetime

SSH = [
    "ssh",
    "-i",
    "~/.ssh/lab_ed25519",
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=no",
    "-o",
    "UserKnownHostsFile=/dev/null",
    "-o",
    "LogLevel=ERROR",
]
MEASURE = " | stats count min(_time) as first_time avg(eval(_indextime - _time)) as lag"


def run_step(step: dict, admin_ips: dict[str, str]) -> dict:
    """Exécute une étape sur kali, target (SSH) ou le contrôleur ; ne lève pas d'erreur."""
    timeout = int(step.get("timeout", 300))
    command = step["run"]
    if step["on"] == "controller":
        argv = ["bash", "-c", command]
    else:
        ssh = [
            part.replace("~", "/home/vagrant", 1) if part.startswith("~") else part for part in SSH
        ]
        argv = [*ssh, f"vagrant@{admin_ips[step['on']]}", command]
    started = time.time()
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        code, output = done.returncode, (done.stdout + done.stderr)[-2000:]
    except subprocess.TimeoutExpired:
        code, output = 124, "délai dépassé"
    return {
        "on": step["on"],
        "run": command,
        "rc": code,
        "duration_s": round(time.time() - started, 1),
        "output": output,
    }


def measure(splunk, expected: dict, t0: float, timeout_s: float = 180, poll_s: float = 10) -> dict:
    """Interroge Splunk jusqu'à obtenir min_count événements ou dépasser timeout_s."""
    deadline = time.time() + timeout_s
    wanted = int(expected.get("min_count", 1))
    while True:
        rows = splunk.oneshot(expected["search"] + MEASURE, earliest=t0)
        row = rows[0] if rows else {}
        count = int(float(row.get("count", 0) or 0))
        if count >= wanted or time.time() >= deadline:
            break
        time.sleep(poll_s)
    first = row.get("first_time")
    status = "detected" if count >= wanted else ("partial" if count > 0 else "missed")
    return {
        "detection": expected["name"],
        "source": expected["source"],
        "technique_id": expected.get("technique"),
        "count": count,
        "status": status,
        "detection_delay_s": round(float(first) - t0, 1) if count and first else None,
        "ingestion_lag_s": round(float(row["lag"]), 2) if count and row.get("lag") else None,
    }


def false_positives(splunk, t0: float) -> list[str]:
    """Alertes du SOC déclenchées depuis t0 (utilisé pour le scénario bénin)."""
    rows = splunk.oneshot(
        'index=_audit action=alert_fired ss_name="SOC-*" | stats count by ss_name', earliest=t0
    )
    return [r["ss_name"] for r in rows if int(float(r.get("count", 0))) > 0]


def run_scenario(
    scenario: dict, splunk, admin_ips: dict[str, str], wait_s: float | None = None
) -> dict:
    t0 = time.time()
    start = datetime.fromtimestamp(t0, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    steps = [run_step(step, admin_ips) for step in scenario["steps"]]
    timeout = wait_s if wait_s is not None else scenario.get("wait_s", 180)
    results = []
    for expected in scenario["expected"]:
        result = measure(splunk, expected, t0, timeout_s=timeout)
        result["technique_id"] = result["technique_id"] or scenario["techniques"][0]
        results.append(result)
    fps = false_positives(splunk, t0) if scenario["id"] == "benign" else []
    cleanup = [run_step(step, admin_ips) for step in scenario.get("cleanup", [])]
    return {
        "id": scenario["id"],
        "name": scenario["name"],
        "techniques": scenario["techniques"],
        "commands": [s["run"] for s in scenario["steps"]],
        "start": start,
        "t0": t0,
        "steps": steps,
        "cleanup": cleanup,
        "results": results,
        "false_positives": fps,
    }
