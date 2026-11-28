"""Client minimal de l'API REST de Splunk (bibliothèque standard uniquement)."""

from __future__ import annotations

import json
import ssl
import urllib.parse
import urllib.request


class SplunkClient:
    def __init__(self, base_url: str, token: str, cafile: str | None = "/etc/lab/pki/ca.crt"):
        self.base_url = base_url.rstrip("/")
        self.token = token
        # TLS toujours vérifié (autorité du laboratoire) ; cafile=None : magasin système.
        self.context = (
            ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        )

    def _post(self, path: str, data: bytes, content_type: str) -> dict:
        request = urllib.request.Request(
            self.base_url + path,
            data=data,
            method="POST",
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": content_type},
        )
        with urllib.request.urlopen(request, context=self.context, timeout=120) as response:
            body = response.read()
        return json.loads(body) if body else {}

    def oneshot(self, search: str, earliest: float, latest: str = "now") -> list[dict]:
        """Recherche « oneshot » : résultats renvoyés en un seul appel."""
        form = urllib.parse.urlencode(
            {
                "search": search
                if search.lstrip().startswith(("search", "|"))
                else "search " + search,
                "exec_mode": "oneshot",
                "output_mode": "json",
                "count": "0",
                "earliest_time": str(earliest),
                "latest_time": latest,
            }
        ).encode()
        return self._post("/services/search/jobs", form, "application/x-www-form-urlencoded").get(
            "results", []
        )

    def send_event(self, index: str, sourcetype: str, event: dict) -> None:
        """Écrit un événement JSON dans un index (point receivers/simple)."""
        query = urllib.parse.urlencode({"index": index, "sourcetype": sourcetype})
        self._post(
            f"/services/receivers/simple?{query}", json.dumps(event).encode(), "application/json"
        )
