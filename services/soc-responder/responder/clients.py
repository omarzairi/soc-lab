"""Clients HTTP des outils pilotés par soc-responder (TLS vérifié avec l'AC du lab).

Chaque client est isolé : la version 3 de DFIR-IRIS (bêta) change l'API, seul
IrisClient serait à adapter (routes /alerts/add et /alerts/escalate de la v2).
"""

from __future__ import annotations

import httpx

IRIS_SEVERITY = {"low": 3, "medium": 4, "high": 5, "critical": 6}


class SplunkClient:
    def __init__(self, url: str, token: str, ca_file: str):
        self.http = httpx.Client(
            base_url=url, verify=ca_file, timeout=30, headers={"Authorization": f"Bearer {token}"}
        )

    def record(self, event: dict) -> None:
        """Journal d'audit : index soar, sourcetype soar:audit (receivers/simple)."""
        self.http.post(
            "/services/receivers/simple",
            params={"index": "soar", "sourcetype": "soar:audit"},
            json=event,
        ).raise_for_status()

    def related(self, src: str, minutes: int = 15) -> list[dict]:
        """Événements de la même source dans tous les index du SOC (enrichissement)."""
        search = (
            f"search (index=nids_suricata OR index=nids_zeek OR index=hids_wazuh OR index=deception) "
            f'src="{src}" | stats count by index sourcetype'
        )
        response = self.http.post(
            "/services/search/jobs",
            data={
                "search": search,
                "exec_mode": "oneshot",
                "output_mode": "json",
                "earliest_time": f"-{minutes}m",
            },
        )
        response.raise_for_status()
        return response.json().get("results", [])


class WazuhClient:
    """Réponse active par l'API du manager 4.14 (script lab-block des agents)."""

    def __init__(self, url: str, user: str, password: str, ca_file: str):
        self.http = httpx.Client(base_url=url, verify=ca_file, timeout=30)
        self.auth = (user, password)

    def _headers(self) -> dict:
        # Jeton JWT valable 15 min : on en redemande un par action (rare).
        response = self.http.post("/security/user/authenticate", auth=self.auth)
        response.raise_for_status()
        return {"Authorization": f"Bearer {response.json()['data']['token']}"}

    def _agent_id(self, name: str, headers: dict) -> str:
        response = self.http.get("/agents", params={"name": name}, headers=headers)
        response.raise_for_status()
        return response.json()["data"]["affected_items"][0]["id"]

    def _command(self, agent: str, arguments: list[str]) -> None:
        headers = self._headers()
        response = self.http.put(
            "/active-response",
            headers=headers,
            params={"agents_list": self._agent_id(agent, headers)},
            json={"command": "!lab-block", "arguments": arguments},
        )
        response.raise_for_status()

    def block(self, agent: str, ip: str, ttl: int) -> None:
        self._command(agent, ["add", ip, str(ttl)])

    def release(self, agent: str) -> None:
        self._command(agent, ["release"])


class IrisClient:
    """DFIR-IRIS v2 : alerte (et escalade en cas) avec l'IOC de l'attaquant."""

    def __init__(self, url: str, api_key: str, ca_file: str):
        self.http = httpx.Client(
            base_url=url, verify=ca_file, timeout=30, headers={"Authorization": f"Bearer {api_key}"}
        )

    def create_alert(self, title, description, severity, src, dest, tags, escalate=False) -> int:
        response = self.http.post(
            "/alerts/add",
            json={
                "alert_title": title,
                "alert_description": description,
                "alert_source": "soc-responder",
                "alert_severity_id": IRIS_SEVERITY.get(severity, 5),
                "alert_status_id": 2,  # « New »
                "alert_customer_id": 1,
                "alert_tags": ",".join(tags),
                "alert_iocs": [
                    {
                        "ioc_value": src,
                        "ioc_description": "adresse de l'attaquant",
                        "ioc_type_id": 76,
                        "ioc_tlp_id": 2,
                    }
                ],
                "alert_assets": [
                    {"asset_name": dest or "inconnu", "asset_ip": dest or "", "asset_type_id": 3}
                ],
            },
        )
        response.raise_for_status()
        alert_id = response.json()["data"]["alert_id"]
        if escalate:
            self.http.post(
                f"/alerts/escalate/{alert_id}",
                json={
                    "case_title": title,
                    "import_as_event": True,
                    "iocs_import_list": [src],
                    "assets_import_list": [],
                    "case_tags": ",".join(tags),
                },
            ).raise_for_status()
        return alert_id


class MispClient:
    """Lot 9 : signale (« sighting ») l'adresse confirmée de l'attaquant à MISP."""

    def __init__(self, url: str, key: str, ca_file: str):
        self.http = httpx.Client(
            base_url=url,
            verify=ca_file,
            timeout=30,
            headers={"Authorization": key, "Accept": "application/json"},
        )

    def sighting(self, value: str) -> None:
        self.http.post(
            "/sightings/add", json={"value": value, "source": "soc-responder"}
        ).raise_for_status()
