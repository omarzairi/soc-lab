"""Icônes des documents PDF.

- Logos des outils : fichiers SVG de Simple Icons (licence CC0) dans icons/ ;
  on n'en garde que le tracé (attribut « d »), recoloré à l'affichage.
- Pictogrammes génériques (bouclier, base de données, leurre…) : dessinés ici,
  en trait, sur une grille 24 × 24.
"""

from __future__ import annotations

import re
from pathlib import Path

ICON_DIR = Path(__file__).with_name("icons")

# Couleurs proches des marques, pour les logos.
BRAND_COLORS = {
    "splunk": "#65A637",
    "grafana": "#F46800",
    "kalilinux": "#367BF0",
    "ansible": "#EE0000",
    "vagrant": "#1868F2",
    "vmware": "#607078",
    "ubuntu": "#E95420",
    "docker": "#2496ED",
    "python": "#3776AB",
    "fastapi": "#009688",
    "githubactions": "#2088FF",
    "git": "#F05032",
    "github": "#181717",
    "nginx": "#009639",
    "postgresql": "#4169E1",
    "mariadb": "#003545",
    "rabbitmq": "#FF6600",
    "redis": "#FF4438",
    "apache": "#D22128",
    "php": "#777BB4",
    "gnubash": "#4EAA25",
    "pytest": "#0A9EDC",
    # Pictogrammes dessinés ici, pour les outils sans logo dans Simple Icons.
    "wazuh": "#3b82f6",
    "suricata": "#0891b2",
    "zeek": "#0d9488",
    "misp": "#db2777",
    "iris": "#7c3aed",
    "cowrie": "#db2777",
    "sigma": "#7c3aed",
    "attack": "#e11d48",
    "windows": "#0284c7",
}

# Pictogrammes en trait (stroke = currentColor).
CUSTOM = {
    "shield": '<path d="M12 3l7 3v5c0 4.6-3 8.3-7 10-4-1.7-7-5.4-7-10V6z"/>',
    "wazuh": (
        '<path d="M12 3l7 3v5c0 4.6-3 8.3-7 10-4-1.7-7-5.4-7-10V6z"/>'
        '<circle cx="12" cy="11.5" r="2.6"/><path d="M7.5 11.5s1.8-3.2 4.5-3.2 4.5 3.2 4.5 3.2"/>'
    ),
    "suricata": (
        '<path d="M4 6h16M4 11h9M4 16h6"/><circle cx="16.5" cy="15.5" r="3.5"/>'
        '<path d="M19 18l2.5 2.5"/>'
    ),
    "zeek": (
        '<path d="M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12z"/>'
        '<circle cx="12" cy="12" r="3"/>'
    ),
    "misp": (
        '<circle cx="6" cy="12" r="2.6"/><circle cx="18" cy="6" r="2.6"/>'
        '<circle cx="18" cy="18" r="2.6"/><path d="M8.3 10.8l7.4-3.6M8.3 13.2l7.4 3.6"/>'
    ),
    "iris": (
        '<rect x="3" y="7" width="18" height="13" rx="2"/>'
        '<path d="M8.5 7V5.2A1.7 1.7 0 0 1 10.2 3.5h3.6a1.7 1.7 0 0 1 1.7 1.7V7M3 12.5h18"/>'
    ),
    "cowrie": (
        '<path d="M8 3.5h8M9.5 3.5v2.3C6.6 7 5 9.3 5 12.6 5 17 8.1 20.5 12 20.5s7-3.5 7-7.9'
        'c0-3.3-1.6-5.6-4.5-6.8V3.5"/><path d="M9 12.5c1 1.4 5 1.4 6 0"/>'
    ),
    "sigma": '<path d="M18 4.5H6.5l6 7.5-6 7.5H18"/>',
    "attack": (
        '<rect x="3" y="3" width="18" height="18" rx="2.5"/>'
        '<path d="M3 9h18M3 15h18M9 3v18M15 3v18"/>'
    ),
    "laptop": '<rect x="4.5" y="5" width="15" height="10.5" rx="1.5"/><path d="M2 19h20"/>',
    "server": (
        '<rect x="3.5" y="4" width="17" height="7" rx="1.5"/>'
        '<rect x="3.5" y="13" width="17" height="7" rx="1.5"/>'
        '<path d="M7 7.5h.01M7 16.5h.01"/>'
    ),
    "database": (
        '<ellipse cx="12" cy="5.5" rx="7.5" ry="2.8"/>'
        '<path d="M4.5 5.5v13c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8v-13M4.5 12c0 1.5 3.4 2.8 7.5 '
        '2.8s7.5-1.3 7.5-2.8"/>'
    ),
    "lock": (
        '<rect x="4.5" y="10.5" width="15" height="10" rx="2"/>'
        '<path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/>'
    ),
    "camera": (
        '<path d="M4 8h3l1.6-2.5h6.8L17 8h3a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V9'
        'a1 1 0 0 1 1-1z"/><circle cx="12" cy="13" r="3.3"/>'
    ),
    "bell": (
        '<path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 2h-15z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>'
    ),
    "user": '<circle cx="12" cy="8" r="3.8"/><path d="M4.5 20.5c1.2-4 4.2-6 7.5-6s6.3 2 7.5 6"/>',
    "target": (
        '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="5"/>'
        '<circle cx="12" cy="12" r="1.5"/>'
    ),
    "terminal": '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="M7 9.5l3 2.5-3 2.5M12 15h5"/>',
    "file": (
        '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/>'
    ),
    "gauge": '<path d="M4 17a8 8 0 1 1 16 0"/><path d="M12 17l4-5.5"/><circle cx="12" cy="17" r="1"/>',
    "globe": (
        '<circle cx="12" cy="12" r="8.5"/>'
        '<path d="M3.5 12h17M12 3.5c2.6 2.4 3.8 5.2 3.8 8.5s-1.2 6.1-3.8 8.5c-2.6-2.4-3.8-5.2-3.8-8.5'
        's1.2-6.1 3.8-8.5z"/>'
    ),
    "key": '<circle cx="8" cy="15" r="4"/><path d="M11 12l8.5-8.5M16.5 6l2.5 2.5M14 8.5l2 2"/>',
    "flask": '<path d="M9.5 3.5h5M10.5 3.5v6L5 19a1 1 0 0 0 .9 1.5h12.2A1 1 0 0 0 19 19l-5.5-9.5v-6"/>'
    '<path d="M7.5 15h9"/>',
    "check": '<circle cx="12" cy="12" r="8.5"/><path d="M8 12.5l2.8 2.8L16.5 9.5"/>',
    "loop": '<path d="M4 12a8 8 0 0 1 14-5.3M20 12a8 8 0 0 1-14 5.3"/><path d="M18 3v4h-4M6 21v-4h4"/>',
    "network": (
        '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/>'
        '<rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-4h12v4"/>'
    ),
    "flame": '<path d="M12 21c4 0 6.5-2.6 6.5-6.2 0-3.9-3-6-4.3-9.8-2.6 2-3 4.4-2.6 6.1C10 10 9 8.5 9.3 '
    '6.5 6.8 8.6 5.5 11.4 5.5 14.8 5.5 18.4 8 21 12 21z"/>',
    "plug": '<path d="M9 3v5M15 3v5M6.5 8h11v3a5.5 5.5 0 0 1-11 0zM12 16.5V21"/>',
    "list": '<path d="M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01"/>',
    "chart": '<path d="M4 20V4M4 20h16"/><path d="M8 16v-4M12 16V8M16 16v-6"/>',
    "cpu": '<rect x="6" y="6" width="12" height="12" rx="1.5"/><rect x="9.5" y="9.5" width="5" height="5"/>'
    '<path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
    "box": '<path d="M12 3l8 4.5v9L12 21l-8-4.5v-9z"/><path d="M4 7.5l8 4.5 8-4.5M12 12v9"/>',
    "windows": '<rect x="3.5" y="3.5" width="7.5" height="7.5" rx="1"/><rect x="13" y="3.5" '
    'width="7.5" height="7.5" rx="1"/><rect x="3.5" y="13" width="7.5" height="7.5" rx="1"/>'
    '<rect x="13" y="13" width="7.5" height="7.5" rx="1"/>',
}


def _brand_path(name: str) -> str | None:
    path = ICON_DIR / f"{name}.svg"
    if not path.exists():
        return None
    match = re.search(r'\sd="([^"]+)"', path.read_text(encoding="utf-8"))
    return match.group(1) if match else None


def icon(name: str, x: float, y: float, size: float, color: str | None = None) -> str:
    """Icône SVG imbriquée, à placer dans un dessin SVG."""
    brand = _brand_path(name)
    if brand is not None:
        color = color or BRAND_COLORS.get(name, "#334155")
        inner = f'<path d="{brand}" fill="currentColor"/>'
    else:
        color = color or BRAND_COLORS.get(name, "#334155")
        inner = (
            '<g fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" '
            f'stroke-linejoin="round">{CUSTOM[name]}</g>'
        )
    return (
        f'<svg x="{x}" y="{y}" width="{size}" height="{size}" viewBox="0 0 24 24" '
        f'color="{color}" style="color:{color}">{inner}</svg>'
    )


def inline(name: str, size: int = 18, color: str | None = None) -> str:
    """Icône autonome, pour le texte HTML."""
    return (
        f'<svg class="ico" width="{size}" height="{size}" viewBox="0 0 {size} {size}">'
        f"{icon(name, 0, 0, size, color)}</svg>"
    )
