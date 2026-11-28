"""Configuration de soc-responder (fichier YAML rendu par le rôle Ansible)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Settings:
    webhook_token: str
    admin_token: str
    # Seul Splunk peut appeler le webhook (adresse socmgmt de la VM splunk).
    allowed_sources: list[str]
    containment_mode: str = "dry-run"  # « enabled » ou « dry-run »
    block_ttl_s: int = 300
    # Adresse de destination → nom de l'agent Wazuh qui doit bloquer.
    agents: dict[str, str] = field(default_factory=dict)
    protected_networks: list[str] = field(default_factory=list)
    allowlist: list[str] = field(default_factory=list)
    idempotency_window_s: int = 600
    misp_enabled: bool = False
    ca_file: str = "/etc/lab/pki/ca.crt"
    splunk_url: str = ""
    splunk_token: str = ""
    wazuh_url: str = ""
    wazuh_user: str = ""
    wazuh_password: str = ""
    iris_url: str = ""
    iris_api_key: str = ""
    misp_url: str = ""
    misp_key: str = ""


def load(path: str | None = None) -> Settings:
    path = path or os.environ.get("RESPONDER_CONFIG", "/etc/soc-responder/config.yml")
    return Settings(**yaml.safe_load(Path(path).read_text(encoding="utf-8")))
