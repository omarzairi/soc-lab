"""Lanceur purple team : « python -m purple attack|report|list » (sur le contrôleur).

attack <ids…|all> [--containment enabled|dry-run]
    verrou de sécurité → scénarios → mesures → résultats dans Splunk
    (index purple) et dans reports/ (registre L4, couche ATT&CK)
report   régénère les rapports depuis la dernière campagne enregistrée
list     liste les scénarios disponibles
"""

from __future__ import annotations

import argparse
import json
import ssl
import subprocess
import sys
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import yaml

from purple import interlock, report, scenarios
from purple.campaign import run_campaign
from purple.runner import run_scenario
from purple.splunk import SplunkClient

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))
from labconfig import enabled_vms, load  # noqa: E402

STATE = REPO / ".lab"
REPORTS = REPO / "reports"
CA = "/etc/lab/pki/ca.crt"
LAB_RUN = "/opt/lab/bin/lab-run"
VERIFY_TIMEOUT_S = 600


def lab_context() -> tuple[dict[str, str], dict]:
    cfg = load(REPO / "config")
    admin = {vm.name: vm.ips()["admin"] for vm in enabled_vms(cfg)}
    return admin, cfg.lots


def selected(ids: list[str], lots: dict) -> list[dict]:
    available = scenarios.load_all(REPO / "purple" / "scenarios")
    errors = [e for s in available for e in scenarios.validate(s)]
    if errors:
        raise SystemExit("Scénarios invalides :\n" + "\n".join(errors))
    runnable = [s for s in available if lots.get(s.get("requires_lot", ""), True)]
    if ids == ["all"]:
        # Le scénario bénin d'abord : il mesure les faux positifs (cahier 6.2).
        return sorted(runnable, key=lambda s: (s["id"] != "benign", s["id"]))
    by_id = {s["id"]: s for s in runnable}
    missing = [i for i in ids if i not in by_id]
    if missing:
        raise SystemExit(f"Scénarios inconnus ou dont le lot est désactivé : {', '.join(missing)}")
    return [by_id[i] for i in ids]


def responder(method: str, path: str, body: dict | None = None) -> None:
    """Pilote soc-responder (lot 7) : mode de confinement, levée des blocages.

    Lève OSError (injoignable, réponse HTTP en erreur) : l'appelant décide."""
    token = (STATE / "secrets" / "soar_admin_token").read_text(encoding="utf-8").split()[0]
    request = urllib.request.Request(
        f"https://soar.socmgmt:8443{path}",
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    urllib.request.urlopen(
        request, context=ssl.create_default_context(cafile=CA), timeout=15
    ).close()


def reverify_isolation() -> None:
    """Rejoue la vérification réelle de l'isolement, puis contrôle la preuve écrite.

    Appelée avant chaque scénario : une VM redémarrée revient connectée."""
    try:
        done = subprocess.run([LAB_RUN, "verify/isolation.yml"], timeout=VERIFY_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise interlock.InterlockError(f"vérification de l'isolement impossible : {exc}") from exc
    if done.returncode != 0:
        raise interlock.InterlockError("vérification de l'isolement en échec (verify/isolation.yml)")
    interlock.check(REPORTS / "isolation" / "latest.json", STATE / "snapshots" / "pre-attack.json")


def _publish(outcome: dict, splunk, run_id: str) -> list[str]:
    """Affiche les mesures et les envoie à Splunk (index purple) ; renvoie les erreurs."""
    for r in outcome["results"]:
        print(f"   {r['status']:<9} {r['detection']} ({r['source']}) délai={r['detection_delay_s']}")
    for r in outcome["results"]:
        event = {
            "time": round(time.time(), 3),
            "run_id": run_id,
            "scenario_id": outcome["id"],
            "isolation_verified": True,
            "t0": outcome["t0"],
            "false_positive": False,
            **r,
        }
        try:
            splunk.send_event("purple", "purple:result", event)
        except (OSError, ValueError) as exc:
            # Splunk absent : inutile de réessayer pour chaque mesure.
            return [f"envoi des résultats à Splunk impossible : {exc}"]
    return []


def play(
    scenario: dict,
    *,
    splunk,
    admin: dict[str, str],
    lots: dict,
    containment: str | None,
    run_id: str,
    control=responder,
) -> dict:
    """Joue un scénario sous contrôle du mode de confinement (lot 7).

    Mode non appliqué → RuntimeError, le scénario n'est pas joué (un test en
    mode « enabled » joué en « dry-run » donnerait un faux résultat). Les
    blocages sont levés même si le scénario échoue ; une levée en échec est
    consignée dans « error »."""
    mode = scenario.get("containment", containment)
    respond = bool(lots.get("response")) and mode is not None
    if respond:
        try:
            control("PUT", "/api/v1/mode", {"containment": mode})
        except OSError as exc:
            raise RuntimeError(f"mode de confinement « {mode} » non appliqué : {exc}") from exc
    print(f"== {scenario['id']} {scenario['name']} ({', '.join(scenario['techniques'])})")
    errors: list[str] = []
    try:
        outcome = run_scenario(scenario, splunk, admin)
        errors += _publish(outcome, splunk, run_id)
    finally:
        if respond and mode == "enabled":
            try:
                control("POST", "/api/v1/release")
            except OSError as exc:
                message = f"levée des blocages en échec : {exc} (expiration automatique)"
                print(f"   {message}")
                errors.append(message)
    if errors:
        outcome["error"] = " ; ".join(errors)
    return outcome


def write_reports(run: dict) -> None:
    annotations_file = REPO / "purple" / "annotations.yml"
    annotations = (
        yaml.safe_load(annotations_file.read_text(encoding="utf-8"))
        if annotations_file.exists()
        else {}
    )
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "register.md").write_text(
        report.register_markdown(run, annotations or {}), encoding="utf-8"
    )
    (REPORTS / "register.csv").write_text(report.register_csv(run), encoding="utf-8")
    layer = json.dumps(report.navigator_layer(run), indent=2, ensure_ascii=False)
    (REPORTS / "attack-navigator-layer.json").write_text(layer + "\n", encoding="utf-8")
    print(
        f"Rapports écrits dans {REPORTS} (register.md, register.csv, attack-navigator-layer.json)"
    )


def attack(ids: list[str], containment: str | None) -> int:
    admin, lots = lab_context()
    plan = selected(ids, lots)
    try:
        proof = interlock.check(
            REPORTS / "isolation" / "latest.json", STATE / "snapshots" / "pre-attack.json"
        )
    except interlock.InterlockError as exc:
        print(f"REFUS : {exc}")
        return 1
    token = (STATE / "secrets" / "splunk_token_runner").read_text(encoding="utf-8").strip()
    splunk = SplunkClient("https://splunk.socmgmt:8089", token, cafile=CA)
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run = {"run_id": run_id, "isolation": proof, "scenarios": [], "aborted": None}

    def run_one(scenario: dict) -> dict:
        return play(
            scenario,
            splunk=splunk,
            admin=admin,
            lots=lots,
            containment=containment,
            run_id=run_id,
        )

    try:
        with interlock.attack_lock(STATE / "attack.lock"):
            run["scenarios"], run["aborted"] = run_campaign(plan, run_one, reverify_isolation)
    finally:
        # Archivé quoi qu'il arrive : les résultats obtenus ne sont jamais perdus.
        (REPORTS / "runs").mkdir(parents=True, exist_ok=True)
        (REPORTS / "runs" / f"{run_id}.json").write_text(
            json.dumps(run, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        write_reports(run)
    if run["aborted"]:
        print(f"ARRÊT : {run['aborted']}")
    failed = [s["id"] for s in run["scenarios"] if s.get("error")]
    if failed:
        print(f"Scénarios en erreur : {', '.join(failed)}")
    return 1 if run["aborted"] or failed else 0


def regenerate() -> int:
    runs = sorted((REPORTS / "runs").glob("*.json"))
    if not runs:
        print("Aucune campagne enregistrée : lancer d'abord « lab attack ».")
        return 1
    write_reports(json.loads(runs[-1].read_text(encoding="utf-8")))
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="purple", description="Lanceur de scénarios d'attaque du SOC"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    attack_p = sub.add_parser("attack")
    attack_p.add_argument("scenarios", nargs="+")
    attack_p.add_argument("--containment", choices=["enabled", "dry-run"])
    sub.add_parser("report")
    sub.add_parser("list")
    args = parser.parse_args(argv)
    if args.command == "attack":
        return attack(args.scenarios, args.containment)
    if args.command == "report":
        return regenerate()
    for s in scenarios.load_all(REPO / "purple" / "scenarios"):
        print(f"{s['id']:<10} {', '.join(s['techniques']):<22} {s['name']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
