"""Modèle du laboratoire : lecture et validation de config/lab.yml.

Ce module transforme le fichier YAML en objets Python simples (réseaux,
machines, flux) et vérifie sa cohérence (adresses dans le bon réseau, pas de
doublon, extrémités de flux connues, tailles définies pour chaque profil).
Il n'utilise que la bibliothèque standard et PyYAML, pour rester lisible.
"""

from __future__ import annotations

import csv
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml

# Valeur spéciale d'une carte réseau : carte d'écoute de la sonde, sans IP.
CAPTURE = "capture"
# Extrémités de flux réservées : toutes les VMs actives, ou l'hôte physique.
ALL = "all"
HOST = "host"
PROTOCOLS = {"tcp", "udp", "icmp", "any"}
CONTAINMENT_MODES = {"enabled", "dry-run"}


@dataclass(frozen=True)
class Network:
    name: str
    cidr: ipaddress.IPv4Network
    host_ip: str | None
    kind: str


@dataclass(frozen=True)
class VM:
    name: str
    box: str
    lot: str
    groups: tuple[str, ...]
    nics: dict[str, str]
    cpus: int | None
    memory_mb: int | None

    def ips(self) -> dict[str, str]:
        """Adresses IP par réseau (la carte d'écoute « capture » n'en a pas)."""
        return {net: ip for net, ip in self.nics.items() if ip != CAPTURE}


@dataclass(frozen=True)
class Flow:
    id: str
    src: str | list[str]
    dst: str | list[str]
    proto: str
    ports: list[int] | None  # None = tous les ports (« any »)
    net: str
    lot: str


@dataclass
class LabConfig:
    networks: dict[str, Network]
    lots: dict[str, bool]
    vms: dict[str, VM]
    flows: list[Flow]
    profile: str
    profiles: dict[str, dict] = field(default_factory=dict)
    settings: dict = field(default_factory=dict)

    def lot_enabled(self, lot: str) -> bool:
        """Les lots du socle (absents de « lots ») sont toujours actifs."""
        return self.lots.get(lot, True)


def _ports(value) -> list[int] | None:
    if value in (None, "any"):
        return None
    return [int(p) for p in value]


def from_dict(data: dict, profile: str = "lite") -> LabConfig:
    """Construit la configuration à partir du YAML déjà chargé."""
    networks = {
        name: Network(
            name=name,
            cidr=ipaddress.ip_network(spec["cidr"]),
            host_ip=spec.get("host_ip"),
            kind=spec.get("kind", "hostonly"),
        )
        for name, spec in data.get("networks", {}).items()
    }
    profiles = data.get("profiles", {})
    sizes = profiles.get(profile, {})
    vms = {}
    for name, spec in data.get("vms", {}).items():
        size = sizes.get(name, {})
        vms[name] = VM(
            name=name,
            box=spec["box"],
            lot=spec.get("lot", "platform"),
            groups=tuple(spec.get("groups", [])),
            nics={net: str(ip) for net, ip in spec.get("nics", {}).items()},
            cpus=size.get("cpus"),
            memory_mb=size.get("memory_mb"),
        )
    flows = [
        Flow(
            id=f["id"],
            src=f["from"],
            dst=f["to"],
            proto=f["proto"],
            ports=_ports(f.get("ports")),
            net=f["net"],
            lot=f.get("lot", "platform"),
        )
        for f in data.get("flows", [])
    ]
    return LabConfig(
        networks=networks,
        lots={k: bool(v) for k, v in data.get("lots", {}).items()},
        vms=vms,
        flows=flows,
        profile=profile,
        profiles=profiles,
        settings=dict(data.get("settings") or {}),
    )


def load(config_dir: Path, profile: str = "lite") -> LabConfig:
    """Charge config_dir/lab.yml pour le profil de dimensionnement demandé."""
    text = (Path(config_dir) / "lab.yml").read_text(encoding="utf-8")
    return from_dict(yaml.safe_load(text), profile)


def enabled_vms(cfg: LabConfig) -> list[VM]:
    """Machines dont le lot est actif, dans l'ordre du fichier."""
    return [vm for vm in cfg.vms.values() if cfg.lot_enabled(vm.lot)]


def _endpoint_names(cfg: LabConfig, endpoint) -> set[str]:
    """Noms connus pour une extrémité de flux (VM, groupe, all, host)."""
    names = set(cfg.vms) | {ALL, HOST}
    for vm in cfg.vms.values():
        names.update(vm.groups)
    items = endpoint if isinstance(endpoint, list) else [endpoint]
    return {item for item in items if item not in names}


def validate(cfg: LabConfig) -> list[str]:
    """Contrôle la cohérence du laboratoire. Liste vide = configuration valide."""
    errors: list[str] = []
    for net in cfg.networks.values():
        if net.host_ip and ipaddress.ip_address(net.host_ip) not in net.cidr:
            errors.append(f"réseau « {net.name} » : l'hôte {net.host_ip} est hors de {net.cidr}")

    owners: dict[str, str] = {
        net.host_ip: "l'hôte physique" for net in cfg.networks.values() if net.host_ip
    }
    for vm in cfg.vms.values():
        for net_name, ip in vm.nics.items():
            net = cfg.networks.get(net_name)
            if net is None:
                errors.append(f"VM « {vm.name} » : réseau inconnu « {net_name} »")
                continue
            if ip == CAPTURE:
                continue
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                errors.append(f"VM « {vm.name} » : adresse invalide « {ip} » sur « {net_name} »")
                continue
            if address not in net.cidr:
                errors.append(
                    f"VM « {vm.name} » : {ip} n'appartient pas au réseau « {net_name} » "
                    f"({net.cidr})"
                )
            if ip in owners:
                errors.append(
                    f"adresse {ip} attribuée à la fois à « {owners[ip]} » et à « {vm.name} »"
                )
            else:
                owners[ip] = vm.name

    for profile, sizes in cfg.profiles.items():
        for name in cfg.vms:
            size = sizes.get(name) or {}
            if "cpus" not in size or "memory_mb" not in size:
                errors.append(f"profil « {profile} » : taille manquante pour la VM « {name} »")

    for flow in cfg.flows:
        if flow.net not in cfg.networks:
            errors.append(f"flux « {flow.id} » : réseau inconnu « {flow.net} »")
        if flow.proto not in PROTOCOLS:
            errors.append(f"flux « {flow.id} » : protocole inconnu « {flow.proto} »")
        for unknown in sorted(_endpoint_names(cfg, flow.src) | _endpoint_names(cfg, flow.dst)):
            errors.append(f"flux « {flow.id} » : extrémité inconnue « {unknown} »")
    mode = cfg.settings.get("response_containment", "dry-run")
    if mode not in CONTAINMENT_MODES:
        errors.append(
            f"settings.response_containment : « {mode} » inconnu (enabled ou dry-run attendu)"
        )
    return errors


def hosts_entries(cfg: LabConfig) -> list[tuple[str, list[str]]]:
    """Lignes de /etc/hosts : une par adresse IP des VMs actives.

    Le nom court (« splunk ») désigne l'adresse du réseau de gestion SOC ;
    une machine sans adresse de gestion (Kali) le reçoit sur le réseau
    surveillé. Chaque adresse a aussi un nom qualifié par réseau.
    """
    entries = []
    for vm in enabled_vms(cfg):
        ips = vm.ips()
        bare_net = "socmgmt" if "socmgmt" in ips else "monitored" if "monitored" in ips else "admin"
        for net, ip in ips.items():
            qualified = f"{vm.name}.{net}"
            if net == bare_net and net == "socmgmt":
                names = [vm.name, qualified]
            elif net == bare_net:
                names = [qualified, vm.name]
            else:
                names = [qualified]
            entries.append((ip, names))
    return entries


@dataclass(frozen=True)
class Artifact:
    key: str
    kind: str
    name: str
    version: str
    provider: str
    relpath: str
    algo: str
    checksum: str
    url: str


def load_artifacts(path: Path) -> dict[str, Artifact]:
    """Lit config/artifacts.tsv (lignes « # » ignorées, première ligne = en-tête)."""
    lines = [
        line
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    reader = csv.DictReader(lines, delimiter="\t")
    return {row["key"]: Artifact(**row) for row in reader}
