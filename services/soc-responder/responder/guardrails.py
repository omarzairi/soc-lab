"""Garde-fous de la réponse automatique (contrat § 12).

Un blocage automatique mal placé couperait le SOC lui-même ou la
démonstration : on ne bloque JAMAIS une adresse des réseaux de gestion ou
d'administration ni de la liste blanche, seulement une adresse IPv4, et une
même alerte pour une même source n'est traitée qu'une fois dans la fenêtre
de suppression.
"""

from __future__ import annotations

import ipaddress
import re
import threading

# Valeur admise pour « src » : une adresse ou un nom d'agent, rien d'autre.
# Elle est insérée dans une recherche Splunk (enrichissement) : aucun espace,
# guillemet, barre verticale ni parenthèse ne doit pouvoir y entrer.
SAFE_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")


def is_safe_token(value: object) -> bool:
    return isinstance(value, str) and SAFE_TOKEN.fullmatch(value) is not None


def can_block(ip: str, protected_networks: list[str], allowlist: list[str]) -> tuple[bool, str]:
    try:
        # IPv4 uniquement : la table nftables lab-block est un ensemble ipv4_addr,
        # et une adresse IPv6 « ::ffff:a.b.c.d » contournerait les réseaux protégés.
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return False, f"adresse IPv4 invalide « {ip} »"
    if str(address) in allowlist:
        return False, f"{address} est sur la liste blanche"
    for network in protected_networks:
        if address in ipaddress.ip_network(network):
            return False, f"{address} appartient au réseau protégé {network}"
    return True, "blocage autorisé"


class Deduplicator:
    """Mémorise une clé (alerte, source, mode) pendant window_s secondes.

    La clé est réservée dès la réception (deux alertes simultanées ne sont pas
    traitées deux fois) et oubliée si le traitement échoue : un échec ne doit
    pas empêcher la tentative suivante."""

    def __init__(self, window_s: int):
        self.window_s = window_s
        self.seen: dict[tuple, float] = {}
        self._lock = threading.Lock()

    def claim(self, key: tuple, now: float) -> bool:
        with self._lock:
            # Purge : la mémoire ne grandit pas sans limite.
            for old in [k for k, t in self.seen.items() if now - t >= self.window_s]:
                del self.seen[old]
            if key in self.seen:
                return False
            self.seen[key] = now
            return True

    def forget(self, key: tuple) -> None:
        with self._lock:
            self.seen.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self.seen.clear()
