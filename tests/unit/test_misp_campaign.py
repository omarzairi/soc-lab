"""Indicateurs de la campagne du laboratoire décrits dans le rôle misp (lot 9).

Seuls les attributs « to_ids » sont exportés vers Suricata, Zeek et le lookup
Splunk de SOC-ALR-10 : l'adresse de Kali ne doit pas l'être (sinon l'alerte se
déclencherait sur tout son trafic, ligne de base bénigne comprise), et
l'empreinte de lab-implant.sh doit être celle du fichier réellement transféré.
"""

import hashlib
from pathlib import Path

import jinja2
import yaml

REPO = Path(__file__).resolve().parents[2]
DEFAULTS = yaml.safe_load(
    (REPO / "ansible" / "roles" / "misp" / "defaults" / "main.yml").read_text(encoding="utf-8")
)


def ansible_lookup(plugin: str, path: str, lstrip: bool = False, rstrip: bool = True):
    """Comportement des lookups file et fileglob d'ansible-core."""
    if plugin == "ansible.builtin.fileglob":
        return path if Path(path).is_file() else ""
    assert plugin == "ansible.builtin.file"
    text = Path(path).read_text(encoding="utf-8")
    if lstrip:
        text = text.lstrip()
    if rstrip:
        text = text.rstrip()
    return text


def ansible_hash(data: str, hashtype: str = "sha1") -> str:
    return hashlib.new(hashtype, data.encode("utf-8")).hexdigest()


def payload_attribute() -> list:
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    env.filters["hash"] = ansible_hash
    path = env.from_string(DEFAULTS["misp_payload_path"]).render(lab_repo_dir=REPO.as_posix())
    expression = DEFAULTS["misp_payload_attribute"].strip().removeprefix("{{").removesuffix("}}")
    return env.compile_expression(expression)(misp_payload_path=path, lookup=ansible_lookup)


def campaign_attribute(value: str) -> dict:
    return next(a for a in DEFAULTS["misp_campaign"]["attributes"] if a["value"] == value)


def test_payload_hash_is_the_hash_of_the_transferred_file():
    payload = REPO / "purple" / "payloads" / "lab-implant.sh"
    (attribute,) = payload_attribute()
    assert attribute["value"] == hashlib.sha256(payload.read_bytes()).hexdigest()
    assert attribute["to_ids"] is True


def test_attacker_address_is_context_not_a_detection_indicator():
    attacker = campaign_attribute("192.168.10.10")
    assert attacker["type"] == "ip-src"
    assert attacker["to_ids"] is False


def test_c2_domain_stays_a_detection_indicator():
    assert campaign_attribute("c2.lab-campaign.example")["to_ids"] is True
