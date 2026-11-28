"""Calcul des règles de pare-feu d'une VM à partir de la matrice des flux.

Chaque flux de config/lab.yml (« from » → « to », protocole, ports, réseau)
devient, sur la machine destinataire, une règle d'entrée nftables par adresse
source. Le rapport et le pare-feu partagent donc la même source.
"""

from __future__ import annotations

from .model import ALL, HOST, LabConfig, enabled_vms


def _items(endpoint) -> list[str]:
    return endpoint if isinstance(endpoint, list) else [endpoint]


def endpoint_vms(cfg: LabConfig, endpoint) -> list[str]:
    """Noms des VMs actives désignées par une extrémité (VM, groupe, « all »)."""
    names: list[str] = []
    for item in _items(endpoint):
        for vm in enabled_vms(cfg):
            if (item == ALL or item == vm.name or item in vm.groups) and vm.name not in names:
                names.append(vm.name)
    return names


def endpoint_addresses(cfg: LabConfig, endpoint, net: str) -> list[str]:
    """Adresses IP, sur le réseau « net », d'une extrémité de flux."""
    addresses: list[str] = []
    if HOST in _items(endpoint) and cfg.networks[net].host_ip:
        addresses.append(cfg.networks[net].host_ip)
    for name in endpoint_vms(cfg, endpoint):
        ip = cfg.vms[name].ips().get(net)
        if ip and ip not in addresses:
            addresses.append(ip)
    return addresses


def firewall_rules(cfg: LabConfig, vm_name: str) -> list[dict]:
    """Règles d'entrée de la VM : une par (flux actif destiné à la VM, source)."""
    own = cfg.vms[vm_name].ips()
    rules = []
    for flow in cfg.flows:
        if not cfg.lot_enabled(flow.lot) or flow.net not in own:
            continue
        if vm_name not in endpoint_vms(cfg, flow.dst):
            continue
        for saddr in endpoint_addresses(cfg, flow.src, flow.net):
            if saddr == own[flow.net]:
                continue  # pas de règle d'une machine vers elle-même
            rules.append(
                {
                    "net": flow.net,
                    "saddr": saddr,
                    "proto": flow.proto,
                    "ports": flow.ports,
                    "flow": flow.id,
                }
            )
    return rules
