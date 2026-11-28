"""Garde-fous de la réponse automatique (contrat § 12).

Un blocage automatique mal placé couperait le SOC lui-même ou la
démonstration : on ne bloque JAMAIS une adresse des réseaux de gestion ou
d'administration ni de la liste blanche, et une même alerte pour une même
source n'est traitée qu'une fois dans la fenêtre de suppression.
"""

from __future__ import annotations

import ipaddress


def can_block(ip: str, protected_networks: list[str], allowlist: list[str]) -> tuple[bool, str]:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False, f"adresse invalide « {ip} »"
    if ip in allowlist:
        return False, f"{ip} est sur la liste blanche"
    for network in protected_networks:
        if address in ipaddress.ip_network(network):
            return False, f"{ip} appartient au réseau protégé {network}"
    return True, "blocage autorisé"


class Deduplicator:
    """Mémorise (alerte, source) pendant window_s secondes."""

    def __init__(self, window_s: int):
        self.window_s = window_s
        self.seen: dict[tuple, float] = {}

    def first_time(self, key: tuple, now: float) -> bool:
        last = self.seen.get(key)
        if last is not None and now - last < self.window_s:
            return False
        self.seen[key] = now
        return True
