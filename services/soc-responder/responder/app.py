"""API HTTP de soc-responder (FastAPI).

POST /hooks             webhook des alertes Splunk (jeton en en-tête + adresse source)
GET  /healthz           état du service
GET|PUT /api/v1/mode    mode de confinement (jeton d'administration)
POST /api/v1/release    lève tous les blocages posés (fin de scénario)
"""

from __future__ import annotations

import hmac
import time
from typing import Literal

from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, field_validator

from responder.guardrails import Deduplicator, is_safe_token
from responder.playbooks import Engine


class Alert(BaseModel):
    search_name: str
    result: dict
    sid: str | None = None
    app: str | None = None
    owner: str | None = None
    results_link: str | None = None

    @field_validator("result")
    @classmethod
    def _source_is_an_address_or_agent(cls, result: dict) -> dict:
        # « src » est inséré dans une recherche Splunk et transmis à Wazuh et
        # MISP : refusé d'emblée s'il n'est pas une adresse ou un nom d'agent.
        src = result.get("src")
        if src is not None and not is_safe_token(src):
            raise ValueError("src invalide : adresse ou nom d'agent attendu")
        return result


class Mode(BaseModel):
    containment: Literal["enabled", "dry-run"]


def _same_secret(given: str | None, expected: str) -> bool:
    """Comparaison en temps constant, sur des octets (un jeton non ASCII ne
    provoque pas d'erreur 500)."""
    return given is not None and hmac.compare_digest(given.encode(), expected.encode())


def create_app(settings, splunk, wazuh, iris, misp, playbooks, clock=time.time) -> FastAPI:
    app = FastAPI(title="soc-responder", version="1.0.0")
    state = {"mode": settings.containment_mode}
    engine = Engine(settings, splunk, wazuh, iris, misp, state)
    by_trigger = {p["trigger"]: p for p in playbooks}
    # Jamais plus longue que le blocage : une attaque qui continue après
    # l'expiration du blocage doit être rebloquée.
    dedup = Deduplicator(min(settings.idempotency_window_s, settings.block_ttl_s))

    def require_admin(authorization: str | None) -> None:
        if not _same_secret(authorization, f"Bearer {settings.admin_token}"):
            raise HTTPException(status_code=401, detail="jeton d'administration requis")

    # Jeton dans l'en-tête Authorization, jamais dans l'URL (journaux d'accès,
    # messages d'erreur).
    @app.post("/hooks", status_code=202)
    def webhook(
        alert: Alert,
        request: Request,
        background: BackgroundTasks,
        authorization: str | None = Header(default=None),
    ):
        if not _same_secret(authorization, f"Bearer {settings.webhook_token}"):
            raise HTTPException(status_code=403, detail="jeton invalide")
        if request.client is None or request.client.host not in settings.allowed_sources:
            raise HTTPException(status_code=403, detail="source non autorisée")
        playbook = by_trigger.get(alert.search_name)
        if playbook is None:
            return {"status": "ignored", "reason": "aucun playbook pour cette alerte"}
        now = clock()
        # Le mode fait partie de la clé : une alerte vue en « dry-run »
        # n'empêche pas le blocage réel une fois le mode « enabled ».
        key = (alert.search_name, alert.result.get("src"), state["mode"])
        if not dedup.claim(key, now=now):
            return {"status": "duplicate"}
        payload = alert.model_dump()

        def process() -> None:
            if not engine.run(playbook, payload, now):
                dedup.forget(key)  # échec : la prochaine alerte retente

        # Réponse immédiate à Splunk ; le playbook s'exécute ensuite.
        background.add_task(process)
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
        released, failed = [], {}
        for agent in sorted(set(settings.agents.values())):
            try:
                wazuh.release(agent)
                released.append(agent)
            except Exception as exc:  # noqa: BLE001 - chaque agent est tenté et consigné
                failed[agent] = str(exc)
        # Fin de scénario : la même attaque rejouée doit être rebloquée.
        dedup.clear()
        result = "ok" if not failed else ("partial" if released else "error")
        engine.audit_admin("released", result=result, detail={"released": released, "failed": failed})
        body = {"released": released, "failed": failed}
        return JSONResponse(status_code=502, content=body) if failed else body

    return app
