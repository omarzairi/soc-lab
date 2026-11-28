"""Description des conteneurs DFIR-IRIS (lot 7) rendue pour le laboratoire.

Alignée sur le .env.model et le docker-compose d'IRIS v2.4.29 : le script
d'initialisation de la base (docker/db/create_user.sh) se connecte avec
« psql --username $POSTGRES_USER » (base par défaut : celle du même nom) puis
« \\c iris_db », et l'application utilise POSTGRES_DB (défaut iris_db).
"""

from pathlib import Path

import jinja2
import yaml

REPO = Path(__file__).resolve().parents[2]
ROLE = REPO / "ansible" / "roles" / "iris"
VARIABLES = {
    "lab_versions": {"iris": "v2.4.29"},
    "lab_nics": {"socmgmt": "192.168.20.14"},
    "lab_pki_host_fullchain": "/etc/lab/pki/host-fullchain.crt",
    "lab_pki_host_key": "/etc/lab/pki/host.key",
    "lab_pki_gid": 2900,
    "iris_db_password": "DbPw",
    "iris_secret_key": "S" * 48,
    "iris_password_salt": "P" * 32,
    "soc_iris_admin_user": "administrator",
    "iris_admin_password": "AdminPw.Aa9",
    "iris_admin_api_key": "K" * 48,
}


def render(name: str) -> str:
    env = jinja2.Environment(trim_blocks=True, undefined=jinja2.StrictUndefined)
    template = env.from_string((ROLE / "templates" / name).read_text(encoding="utf-8"))
    return template.render(**VARIABLES)


def env_file() -> dict:
    lines = render("env.j2").splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def services() -> dict:
    return yaml.safe_load(render("compose.yml.j2"))["services"]


def test_database_names_match_the_iris_env_model():
    env = env_file()
    assert env["POSTGRES_USER"] == "postgres"
    assert env["POSTGRES_DB"] == "iris_db"


def test_admin_role_differs_from_the_bootstrap_superuser():
    env = env_file()
    assert env["POSTGRES_ADMIN_USER"] not in ("", env["POSTGRES_USER"])


def test_nginx_runs_as_www_data_and_can_read_the_tls_key():
    # L'image iriswebapp_nginx tourne sous « USER www-data » et la clé
    # montée est en 0640 root:lab-pki.
    nginx = services()["nginx"]
    assert "/etc/lab/pki/host.key:/www/certs/host.key:ro" in nginx["volumes"]
    assert nginx["group_add"] == ["2900"]


def test_rabbitmq_has_room_above_its_memory_watermark():
    # Seuil d'alarme par défaut : 40 % de la mémoire vue par RabbitMQ ; avec
    # 256 Mo (≈ 102 Mo de seuil) le nœud bloque les publications de Celery.
    limit = services()["rabbitmq"]["mem_limit"]
    assert limit.endswith("m") and int(limit[:-1]) >= 512


def test_nginx_healthcheck_waits_for_the_first_start_of_the_app():
    # Sonde de l'image : curl --fail toutes les 5 s, sans délai de démarrage.
    # Tant que l'application initialise la base, nginx répond 502 : sans délai,
    # le conteneur devient « unhealthy » et « docker compose up --wait » échoue.
    tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
    compose = next(t for t in tasks if "community.docker.docker_compose_v2" in t)
    start_period = services()["nginx"]["healthcheck"]["start_period"]
    assert start_period.endswith("s")
    assert int(start_period[:-1]) >= compose["community.docker.docker_compose_v2"]["wait_timeout"]
    assert "test" not in services()["nginx"]["healthcheck"]
