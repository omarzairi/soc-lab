#!/usr/bin/env python3
"""Génère la matrice des flux du rapport (docs/fr/flux.md) depuis config/lab.yml.

Utilisation : python scripts/tools/render_flows.py config/ > docs/fr/flux.md

Tous les lots sont considérés comme actifs, pour que le rapport montre la
matrice complète ; la colonne « Lot » indique à quel lot appartient chaque
flux. Les groupes (ex. « forwarders ») sont développés en une ligne par
machine : chaque ligne correspond à une règle de pare-feu réelle.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from labconfig import endpoint_vms, from_dict  # noqa: E402
from labconfig.model import HOST  # noqa: E402

HEADER = """# Matrice des flux autorisés

> Fichier GÉNÉRÉ par `scripts/tools/render_flows.py` depuis `config/lab.yml` :
> ne pas le modifier à la main (la CI vérifie qu'il est à jour).

Chaque ligne est un flux autorisé ; tout le reste est refusé par le pare-feu
nftables de la machine destinataire (politique « tout refuser sauf »). Les
flux du cahier (tableau 3) sont ceux des lots `hids`, `siem`, `dashboards`
et `monitored-services` ; les autres sont des ajouts justifiés dans la
conception (administration hors bande, extensions).

| Flux | Source | Destination | Port | Réseau | Lot |
|---|---|---|---|---|---|
"""


def ports_label(proto: str, ports: list[int] | None) -> str:
    if proto == "any":
        return "tous"
    if proto == "icmp":
        return "icmp"
    if ports is None:
        return f"tous/{proto}"
    return f"{','.join(str(p) for p in ports)}/{proto}"


def sources(cfg, endpoint) -> list[str]:
    items = endpoint if isinstance(endpoint, list) else [endpoint]
    names = ["hôte (analyste)"] if HOST in items else []
    return names + endpoint_vms(cfg, endpoint)


def render(config_dir: Path) -> str:
    data = yaml.safe_load((config_dir / "lab.yml").read_text(encoding="utf-8"))
    data["lots"] = {name: True for name in data.get("lots", {})}
    cfg = from_dict(data)
    lines = [HEADER]
    for flow in cfg.flows:
        for src in sources(cfg, flow.src):
            for dst in endpoint_vms(cfg, flow.dst):
                if src == dst:
                    continue
                port = ports_label(flow.proto, flow.ports)
                lines.append(f"| {flow.id} | {src} | {dst} | {port} | {flow.net} | {flow.lot} |\n")
    return "".join(lines)


def main(argv: list[str]) -> int:
    config_dir = Path(argv[0]) if argv else Path("config")
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    sys.stdout.write(render(config_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
