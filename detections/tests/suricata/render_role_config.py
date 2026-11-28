#!/usr/bin/env python3
"""Rend la configuration Suricata du rôle Ansible pour la tester hors VM.

Lit ansible/roles/suricata/defaults/main.yml et produit, dans le dossier
indiqué, suricata.yaml et threshold.config tels que le rôle les écrirait.
Utilisé par run.sh : « suricata -T » et le rejeu des pcaps portent alors sur
la configuration RÉELLE de la sonde, pas sur celle du paquet.

Les modèles n'emploient que des variables « suricata_* » sans expression
Jinja et des filtres Jinja standard : jinja2 et PyYAML suffisent (pas besoin
d'Ansible). Code de sortie 3 si l'un des deux modules manque.

Usage : render_role_config.py <dossier du rôle> <dossier de sortie>
"""

from __future__ import annotations

import sys
from pathlib import Path


def main(role: Path, output: Path) -> int:
    try:
        import jinja2
        import yaml
    except ImportError as error:
        print(f"module absent ({error.name}) : rendu du rôle ignoré", file=sys.stderr)
        return 3
    variables = yaml.safe_load((role / "defaults" / "main.yml").read_text(encoding="utf-8"))
    environment = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(role / "templates")),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
    )
    for name in ("suricata.yaml", "threshold.config"):
        text = environment.get_template(f"{name}.j2").render(**variables)
        (output / name).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
