"""API HTTP de soc-responder (FastAPI).

POST /hooks/{token}     webhook des alertes Splunk (jeton + adresse source)
GET  /healthz           état du service
GET|PUT /api/v1/mode    mode de confinement (jeton d'administration)
POST /api/v1/release    lève tous les blocages posés (fin de scénario)
"""

from __future__ import annotations

import hmac
import time
from typing import Literal

from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

from responder.guardrails import Deduplicator
from responder.playbooks import Engine


class Alert(BaseModel):
    search_name: str
    result: dict
    sid: str | None = None
    app: str | None = None
    owner: str | None = None
    results_link: str | None = None


class Mode(BaseModel):
    containment: Literal["enabled", "dry-run"]


def create_app(settings, splunk, wazuh, iris, misp, playbooks) -> FastAPI:
    app = FastAPI(title="soc-responder", version="1.0.0")
    state = {"mode": settings.containment_mode}
    engine = Engine(settings, splunk, wazuh, iris, misp, state)
    by_trigger = {p["trigger"]: p for p in playbooks}
    dedup = Deduplicator(settings.idempotency_window_s)

    def require_admin(authorization: str | None) -> None:
        expected = f"Bearer {settings.admin_token}"
        if not authorization or not hmac.compare_digest(authorization, expected):
            raise HTTPException(status_code=401, detail="jeton d'administration requis")

    @app.post("/hooks/{token}", status_code=202)
    def webhook(token: str, alert: Alert, request: Request, background: BackgroundTasks):
        # Comparaison en temps constant : le chronométrage ne renseigne pas sur le jeton.
        if not hmac.compare_digest(token, settings.webhook_token):
            raise HTTPException(status_code=403, detail="jeton invalide")
        if request.client is None or request.client.host not in settings.allowed_sources:
            raise HTTPException(status_code=403, detail="source non autorisée")
        playbook = by_trigger.get(alert.search_name)
        if playbook is None:
            return {"status": "ignored", "reason": "aucun playbook pour cette alerte"}
        if not dedup.first_time((alert.search_name, alert.result.get("src")), now=time.time()):
            return {"status": "duplicate"}
        # Réponse immédiate à Splunk ; le playbook s'exécute ensuite.
        background.add_task(engine.run, playbook, alert.model_dump(), time.time())
        return {"status": "accepted", "playbook": playbook["name"]}

    @app.get("/healthz")
    def health():
        return {"status": "ok", "containment": state["mode"]}

    @app.get("/api/v1/mode")
    def get_mode(authorization: str | None = Header(default=None)):
        require_admin(authorization)
        return {"containment": state["mode"]}

    @app.put("/api/v1/mode")
    def put_mode(mode: Mode, authorization: str | None = Header(default=None)):
        require_admin(authorization)
        state["mode"] = mode.containment
        return {"containment": state["mode"]}

    @app.post("/api/v1/release")
    def release(authorization: str | None = Header(default=None)):
        require_admin(authorization)
        agents = sorted(set(settings.agents.values()))
        for agent in agents:
            wazuh.release(agent)
        return {"released": agents}

    return app
