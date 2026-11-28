#!/usr/bin/env python3
"""Inventaire dynamique Ansible du laboratoire, calculé depuis config/lab.yml.

Ansible exécute ce script avec « --list » (tout l'inventaire) ou
« --host <nom> » (variables d'une machine). Il ne contient aucune donnée :
tout vient de config/lab.yml, validé avant usage (une erreur de configuration
arrête Ansible avec un message en français, au lieu d'un déploiement faux).

Variables d'environnement (utiles pour les tests) :
  LAB_CONFIG_DIR     dossier contenant lab.yml et artifacts.tsv (défaut : config/)
  LAB_PROVIDER_FILE  fichier contenant le fournisseur (défaut : .lab/provider)
  LAB_PROFILE        profil de dimensionnement (défaut : .lab/profile ou « lite »)
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import yaml  # noqa: E402

from labconfig import (  # noqa: E402
    CAPTURE,
    enabled_vms,
    firewall_rules,
    hosts_entries,
    load,
    load_artifacts,
    validate,
)

# Préfixes MAC des cartes « segment » : identiques à vagrant/lab_config.rb.
MAC_PREFIX = {"vmware_desktop": "00:50:56:3a:10", "virtualbox": "08:00:27:3a:10"}


def read_text(path: Path, fallback: str) -> str:
    """Contenu d'un fichier d'état de .lab/, ou la valeur par défaut s'il manque."""
    try:
        return path.read_text(encoding="utf-8").strip() or fallback
    except OSError:
        return fallback


def segment_macs(nics: dict[str, str], provider: str) -> dict[str, str]:
    """Adresse MAC des cartes « segment » (réseau surveillé / écoute de la sonde).

    Ces cartes ne sont pas configurées par Vagrant : Ansible les reconnaît à
    leur MAC, fixée par le Vagrantfile, pour les renommer mon0 / capture0.
    """
    ip = nics.get("monitored")
    if ip is None:
        return {}
    prefix = MAC_PREFIX.get(provider, MAC_PREFIX["vmware_desktop"])
    if ip == CAPTURE:
        return {"capture": f"{prefix}:fe"}
    return {"monitored": f"{prefix}:{int(ip.rsplit('.', 1)[1]):02x}"}


def build(config_dir: Path, provider: str, profile: str) -> dict:
    cfg = load(config_dir, profile)
    errors = validate(cfg)
    if errors:
        raise ValueError("\n".join(errors))

    versions_file = config_dir / "versions.yml"
    versions = {}
    if versions_file.exists():
        versions = yaml.safe_load(versions_file.read_text(encoding="utf-8")).get("software", {})
    artifacts = {
        key: {"relpath": a.relpath, "algo": a.algo, "checksum": a.checksum, "version": a.version}
        for key, a in load_artifacts(config_dir / "artifacts.tsv").items()
    }

    inventory: dict = {"_meta": {"hostvars": {}}}
    groups: dict[str, list[str]] = {}
    for vm in enabled_vms(cfg):
        for group in vm.groups:
            groups.setdefault(group, []).append(vm.name)
        inventory["_meta"]["hostvars"][vm.name] = {
            "ansible_host": vm.ips()["admin"],
            "lab_nics": vm.ips(),
            "lab_firewall_rules": firewall_rules(cfg, vm.name),
            "lab_segment_macs": segment_macs(vm.nics, provider),
        }
    for group, hosts in groups.items():
        inventory[group] = {"hosts": hosts}
    inventory["all"] = {
        "children": sorted(groups) + ["ungrouped"],
        "vars": {
            "lab_profile": profile,
            "lab_provider": provider,
            "lab_lots": cfg.lots,
            "lab_settings": cfg.settings,
            "lab_networks": {
                name: {"cidr": str(net.cidr), "host_ip": net.host_ip}
                for name, net in cfg.networks.items()
            },
            "lab_ips": {vm.name: vm.ips() for vm in enabled_vms(cfg)},
            "lab_hosts_entries": [[ip, names] for ip, names in hosts_entries(cfg)],
            "lab_artifacts": artifacts,
            "lab_versions": versions,
        },
    }
    return inventory


def main(argv: list[str]) -> int:
    config_dir = Path(os.environ.get("LAB_CONFIG_DIR", REPO / "config"))
    provider_file = Path(os.environ.get("LAB_PROVIDER_FILE", REPO / ".lab" / "provider"))
    provider = read_text(provider_file, "vmware_desktop")
    profile = os.environ.get("LAB_PROFILE") or read_text(REPO / ".lab" / "profile", "lite")
    try:
        inventory = build(config_dir, provider, profile)
    except ValueError as exc:
        print(f"config/lab.yml invalide :\n{exc}", file=sys.stderr)
        return 1

    if len(argv) >= 2 and argv[0] == "--host":
        print(json.dumps(inventory["_meta"]["hostvars"].get(argv[1], {})))
    else:
        print(json.dumps(inventory, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
