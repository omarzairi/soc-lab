"""Point d'entrée du conteneur : configuration réelle + clients HTTP réels."""

from __future__ import annotations

from pathlib import Path

from responder.app import create_app
from responder.clients import IrisClient, MispClient, SplunkClient, WazuhClient
from responder.config import load
from responder.playbooks import load_playbooks

settings = load()
app = create_app(
    settings,
    splunk=SplunkClient(settings.splunk_url, settings.splunk_token, settings.ca_file),
    wazuh=WazuhClient(
        settings.wazuh_url, settings.wazuh_user, settings.wazuh_password, settings.ca_file
    ),
    iris=IrisClient(settings.iris_url, settings.iris_api_key, settings.ca_file),
    misp=MispClient(settings.misp_url, settings.misp_key, settings.ca_file)
    if settings.misp_enabled
    else None,
    playbooks=load_playbooks(Path(__file__).resolve().parents[1] / "playbooks"),
)
