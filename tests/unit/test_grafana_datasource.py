"""Source de données Splunk de Grafana (Infinity 4.1.8, rôle grafana).

Sans vérification personnalisée, le test de santé d'Infinity ne fait que
valider ses réglages : « lab verify » (verify/dashboards.yml) passerait avec un
jeton refusé, une AC fausse ou un port fermé. L'URL de vérification doit
appeler Splunk avec le jeton, et rester dans les hôtes autorisés.
"""

from pathlib import Path

import jinja2
import yaml

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = REPO / "ansible" / "roles" / "grafana" / "templates" / "datasource-splunk.yaml.j2"
API = "https://splunk.socmgmt:8089"


def datasource() -> dict:
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)
    text = env.from_string(TEMPLATE.read_text(encoding="utf-8")).render(
        grafana_infinity_id="yesoreyeram-infinity-datasource",
        soc_splunk_api_url=API,
        grafana_splunk_token="T0ken",
        lab_secrets_dir="/srv/lab/.lab/secrets",
        lookup=lambda plugin, path: "-----BEGIN CERTIFICATE-----\nAC\n-----END CERTIFICATE-----",
    )
    return yaml.safe_load(text)["datasources"][0]


def test_health_check_calls_splunk_with_the_token():
    data = datasource()["jsonData"]
    assert data["customHealthCheckEnabled"] is True
    assert data["customHealthCheckUrl"] == (
        f"{API}/services/authentication/current-context?output_mode=json"
    )


def test_health_check_url_is_an_allowed_host():
    data = datasource()["jsonData"]
    assert any(data["customHealthCheckUrl"].startswith(h + "/") for h in data["allowedHosts"])
