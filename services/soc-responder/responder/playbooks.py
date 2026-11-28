"""Moteur de playbooks : une alerte Splunk → une suite d'étapes déclarées en YAML.

Étapes : enrich (contexte Splunk), case (alerte DFIR-IRIS), contain (blocage
par Wazuh, soumis aux garde-fous et au mode), share (signalement à MISP,
lot 9). Chaque étape écrit un événement d'audit dans Splunk (index soar) :
ce que le service a fait, et pourquoi.
"""

from __future__ import annotations

import math
import time
from pathlib import Path

import yaml

from responder.guardrails import can_block

STEP_TYPES = {"enrich", "case", "contain", "share"}


def load_playbooks(directory: Path) -> list[dict]:
    files = sorted(Path(directory).glob("*.yml"))
    playbooks = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in files]
    for playbook in playbooks:
        unknown = {s["type"] for s in playbook["steps"]} - STEP_TYPES
        if unknown:
            raise ValueError(f"playbook {playbook['name']} : étapes inconnues {sorted(unknown)}")
    return playbooks


def _epoch(*values, default: float) -> float:
    """Premier horodatage lisible parmi values (Splunk envoie des chaînes)."""
    for value in values:
        try:
            number = float(value)
        except (TypeError, ValueError):
            continue
        if math.isfinite(number):
            return number
    return default


class Engine:
    def __init__(self, settings, splunk, wazuh, iris, misp, state):
        self.settings = settings
        self.splunk, self.wazuh, self.iris, self.misp = splunk, wazuh, iris, misp
        self.state = state  # état partagé avec l'API : mode de confinement courant

    def audit(self, event_type: str, ctx: dict, **fields) -> None:
        now = time.time()
        event = {
            "time": round(now, 3),
            "event_type": event_type,
            "playbook": ctx["playbook"],
            "search_name": ctx["search_name"],
            "src": ctx["src"],
            "dest": ctx["dest"],
            "alert_time": ctx["alert_time"],
            "received_time": ctx["received_time"],
            "action_time": round(now, 3),
            "mode": self.state["mode"],
            **fields,
        }
        try:
            self.splunk.record(event)
        except Exception as exc:  # noqa: BLE001 - l'audit ne doit pas bloquer la réponse
            print(f"audit impossible : {exc}")

    def audit_admin(self, event_type: str, **fields) -> None:
        """Audit d'une action d'administration (levée des blocages…)."""
        now = time.time()
        ctx = {
            "playbook": "admin",
            "search_name": "",
            "src": None,
            "dest": None,
            "alert_time": now,
            "received_time": now,
        }
        self.audit(event_type, ctx, **fields)

    def run(self, playbook: dict, payload: dict, received_time: float) -> bool:
        """Exécute les étapes ; renvoie False si l'une d'elles a échoué."""
        result = payload.get("result", {})
        alert_time = _epoch(
            result.get("first_time"), result.get("last_time"), default=received_time
        )
        ctx = {
            "playbook": playbook["name"],
            "search_name": payload["search_name"],
            "src": result.get("src"),
            "dest": result.get("dest"),
            "alert_time": alert_time,
            "received_time": received_time,
            "case_id": None,
        }
        self.audit("received", ctx, result="ok")
        ok = True
        for step in playbook["steps"]:
            try:
                getattr(self, "step_" + step["type"])(ctx, payload, step)
            except Exception as exc:  # noqa: BLE001 - étape en échec auditée, la suite continue
                ok = False
                self.audit("error", ctx, result="error", detail=f"{step['type']} : {exc}")
        return ok

    def step_enrich(self, ctx, payload, step):
        ctx["related"] = self.splunk.related(ctx["src"], minutes=step.get("minutes", 15))
        self.audit("enriched", ctx, result="ok", detail=ctx["related"])

    def step_case(self, ctx, payload, step):
        result = payload.get("result", {})
        description = (
            f"Alerte Splunk {ctx['search_name']} : source {ctx['src']}, destination {ctx['dest']}, "
            f"règle {result.get('rule_id')}, {result.get('count')} événement(s). "
            f"Recherche : {payload.get('results_link')}"
        )
        ctx["case_id"] = self.iris.create_alert(
            title=f"{ctx['search_name']} — {ctx['src']}",
            description=description,
            severity=step.get("severity", "high"),
            src=ctx["src"],
            dest=ctx["dest"],
            tags=step.get("tags", []),
            escalate=step.get("escalate", False),
        )
        self.audit("case", ctx, result="ok", case_id=ctx["case_id"])

    def step_contain(self, ctx, payload, step):
        settings = self.settings
        allowed, reason = can_block(
            ctx["src"] or "", settings.protected_networks, settings.allowlist
        )
        if not allowed:
            self.audit("skipped", ctx, result="refused", detail=reason)
            return
        # Seuls les agents des destinations attaquées bloquent ; destination
        # inconnue = refus (jamais de blocage « partout » à l'aveugle).
        dests = [d.strip() for d in str(ctx["dest"] or "").split(",") if d.strip()]
        agents = sorted({settings.agents[d] for d in dests if d in settings.agents})
        if not agents:
            self.audit(
                "skipped",
                ctx,
                result="refused",
                detail=f"destination sans agent Wazuh connu : {ctx['dest']}",
            )
            return
        enabled = self.state["mode"] == "enabled"
        if enabled:
            for agent in agents:
                self.wazuh.block(agent, ctx["src"], settings.block_ttl_s)
        self.audit(
            "contained",
            ctx,
            result="ok" if enabled else "simulated",
            ttl_s=settings.block_ttl_s,
            detail={"agents": agents},
            mttr_s=round(max(0.0, time.time() - ctx["alert_time"]), 1),
            case_id=ctx["case_id"],
        )

    def step_share(self, ctx, payload, step):
        if not self.settings.misp_enabled:
            self.audit("skipped", ctx, result="misp-disabled", detail="lot 9 (cti) inactif")
            return
        self.misp.sighting(ctx["src"])
        self.audit("shared", ctx, result="ok")
