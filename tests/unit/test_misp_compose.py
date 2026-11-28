"""Description des conteneurs MISP (lot 9) rendue pour le laboratoire.

Depuis misp-docker 2.5.x, misp-core ne contient plus que PHP-FPM (port 9002
interne) : le HTTPS est servi par le conteneur misp-nginx, qui doit donc
recevoir les certificats, la publication du port et le groupe lab-pki (nginx
tourne sous l'UID 101 et la clé est en 0640 root:lab-pki). Le mot de passe de
Valkey ne doit pas figurer sur la ligne de commande (visible par ps et
docker inspect).
"""

import json
from pathlib import Path

import jinja2
import yaml

REPO = Path(__file__).resolve().parents[2]
ROLE = REPO / "ansible" / "roles" / "misp"
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8"))
REDIS_PASSWORD = "R3disSecretValue"
VARIABLES = {
    "lab_nics": {"socmgmt": "192.168.20.13"},
    "lab_pki_host_fullchain": "/etc/lab/pki/host-fullchain.crt",
    "lab_pki_host_key": "/etc/lab/pki/host.key",
    "lab_pki_gid": 2900,
    "misp_redis_password": REDIS_PASSWORD,
    "misp_admin_password": "AdminPw.Aa9",
    "misp_admin_key": "K" * 40,
    "misp_encryption_key": "E" * 32,
    "misp_db_password": "DbPw",
    "misp_db_root_password": "DbRootPw",
    "soc_misp_admin_email": "admin@soc-lab.local",
}


def render(name: str) -> str:
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)
    # Valeurs par défaut du rôle sans expression Jinja (images, URL, UID).
    variables = {k: v for k, v in DEFAULTS.items() if not (isinstance(v, str) and "{{" in v)}
    variables.update(VARIABLES)
    return env.from_string((ROLE / "templates" / name).read_text(encoding="utf-8")).render(
        **variables
    )


def services() -> dict:
    return yaml.safe_load(render("compose.yml.j2"))["services"]


def env_file() -> dict:
    lines = render("env.j2").splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def test_nginx_image_follows_the_core_tag():
    nginx = services()["misp-nginx"]
    core_tag = DEFAULTS["misp_core_image"].rsplit(":", 1)[1]
    assert nginx["image"] == f"ghcr.io/misp/misp-docker/misp-nginx:{core_tag}"


def test_only_nginx_publishes_https_on_the_soc_management_address():
    svc = services()
    assert svc["misp-nginx"]["ports"] == ["192.168.20.13:443:8443"]
    assert "ports" not in svc["misp-core"]


def test_nginx_mounts_the_lab_certificate_and_can_read_the_key():
    nginx = services()["misp-nginx"]
    assert "/etc/lab/pki/host-fullchain.crt:/etc/nginx/certs/cert.pem:ro" in nginx["volumes"]
    assert "/etc/lab/pki/host.key:/etc/nginx/certs/key.pem:ro" in nginx["volumes"]
    assert nginx["group_add"] == ["2900"]


def test_core_no_longer_mounts_certificates():
    volumes = services()["misp-core"]["volumes"]
    assert not [v for v in volumes if "/etc/nginx/certs" in v]


def test_nginx_talks_fastcgi_to_core():
    environment = services()["misp-nginx"]["environment"]
    assert environment["FASTCGI_LISTEN"] == "misp-core:9002"
    assert environment["FASTCGI_LISTEN_STATUS"] == "misp-core:9003"
    assert environment["BASE_URL"] == env_file()["BASE_URL"]
    assert env_file()["BASE_URL"].startswith("https://")


def test_nginx_does_not_receive_the_secrets():
    nginx = services()["misp-nginx"]
    assert "env_file" not in nginx
    assert "AdminPw" not in json.dumps(nginx)


def test_valkey_password_is_not_on_the_command_line():
    redis = services()["redis"]
    assert REDIS_PASSWORD not in json.dumps(redis)
    assert "--requirepass" not in json.dumps(redis)


def test_valkey_reads_its_password_from_a_mounted_file():
    redis = services()["redis"]
    target = redis["command"][-1]
    assert any(v.endswith(f":{target}:ro") for v in redis["volumes"])
    assert f"requirepass {REDIS_PASSWORD}" in render("valkey.conf.j2").splitlines()
