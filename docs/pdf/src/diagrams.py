"""Schémas SVG des documents PDF (style « tableau blanc » : grille de points,
cartes blanches, zones colorées en pointillés, flèches arrondies)."""

from __future__ import annotations

from html import escape

from icons import icon

INK = "#0f172a"
MUTED = "#64748b"
LINE = "#94a3b8"
ROSE = "#f43f5e"
BLUE = "#3b82f6"
VIOLET = "#8b5cf6"
CYAN = "#06b6d4"
EMERALD = "#10b981"
AMBER = "#f59e0b"
ORANGE = "#f97316"
INDIGO = "#6366f1"
PINK = "#ec4899"
SLATE = "#64748b"
SKY = "#0ea5e9"
TEAL = "#14b8a6"

SANS = "'Segoe UI Variable Text','Segoe UI',system-ui,sans-serif"
MONO = "'Cascadia Mono','Cascadia Code',Consolas,monospace"


def esc(text: str) -> str:
    return escape(str(text), quote=True)


class Node:
    def __init__(self, x: float, y: float, w: float, h: float):
        self.x, self.y, self.w, self.h = x, y, w, h

    @property
    def cx(self) -> float:
        return self.x + self.w / 2

    @property
    def cy(self) -> float:
        return self.y + self.h / 2

    @property
    def top(self) -> tuple[float, float]:
        return (self.cx, self.y)

    @property
    def bottom(self) -> tuple[float, float]:
        return (self.cx, self.y + self.h)

    @property
    def left(self) -> tuple[float, float]:
        return (self.x, self.cy)

    @property
    def right(self) -> tuple[float, float]:
        return (self.x + self.w, self.cy)


class Canvas:
    def __init__(self, w: int, h: int, grid: bool = True):
        self.w, self.h, self.grid = w, h, grid
        self.back: list[str] = []
        self.parts: list[str] = []
        self.markers: dict[str, str] = {}

    # --- primitives -----------------------------------------------------------
    def text(self, x, y, s, size=12, color=INK, weight=400, anchor="start", mono=False, back=False):
        family = MONO if mono else SANS
        out = (
            f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{weight}" '
            f'text-anchor="{anchor}" font-family="{family}">{esc(s)}</text>'
        )
        (self.back if back else self.parts).append(out)

    def lines(self, x, y, rows, size=11, color=MUTED, weight=400, anchor="start", gap=None):
        gap = gap or size * 1.35
        for i, row in enumerate(rows):
            self.text(x, y + i * gap, row, size=size, color=color, weight=weight, anchor=anchor)

    def pill(self, x, y, s, color, solid=False, size=10, mono=True, anchor="start"):
        width = len(s) * size * (0.61 if mono else 0.56) + 12
        if anchor == "middle":
            x -= width / 2
        fill = f'fill="{color}"' if solid else f'fill="{color}" fill-opacity="0.13"'
        self.parts.append(
            f'<rect x="{x:.1f}" y="{y}" width="{width:.1f}" height="{size + 8}" '
            f'rx="{(size + 8) / 2}" {fill}/>'
        )
        self.text(
            x + width / 2, y + size + 2.5, s, size=size, weight=650,
            color="#ffffff" if solid else color, anchor="middle", mono=mono,
        )
        return width

    def chips(self, x, y, chips, anchor="start", size=10):
        widths = [len(t) * size * 0.61 + 12 for t, _ in chips]
        total = sum(widths) + 5 * (len(chips) - 1)
        cx = x - total / 2 if anchor == "middle" else x
        for (label, color), width in zip(chips, widths, strict=True):
            self.pill(cx, y, label, color, size=size)
            cx += width + 5

    def zone(self, x, y, w, h, label=None, color=INDIGO, icon_name=None, dashed=True,
             opacity=0.05, rx=16, sub=None):
        dash = ' stroke-dasharray="7 5"' if dashed else ""
        self.back.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{color}" '
            f'fill-opacity="{opacity}" stroke="{color}" stroke-opacity="0.75" '
            f'stroke-width="1.4"{dash}/>'
        )
        if label:
            tx = x + 14
            if icon_name:
                self.back.append(icon(icon_name, x + 12, y + 10, 16, color))
                tx = x + 34
            self.text(tx, y + 23, label, size=12, color=color, weight=700, back=True)
            if sub:
                self.text(tx, y + 38, sub, size=10.5, color=MUTED, back=True)

    def node(self, x, y, w, h, title, sub=None, icon_name=None, color=INDIGO, chips=(),
             badge=None, layout="h", title_size=13):
        n = Node(x, y, w, h)
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="#ffffff" '
            f'stroke="#e2e8f0" stroke-width="1.2" filter="url(#sh)"/>'
        )
        subs = [sub] if isinstance(sub, str) else list(sub or [])
        if layout == "v":
            tx, ty = x + w / 2 - 18, y + 12
            self._tile(tx, ty, color, icon_name)
            self.text(x + w / 2, y + 66, title, size=title_size, weight=700, anchor="middle")
            self.lines(x + w / 2, y + 81, subs, size=10.5, anchor="middle")
            if chips:
                self.chips(x + w / 2, y + h - 24, chips, anchor="middle")
        else:
            ty = y + 12 if (subs or chips) and h > 70 else y + (h - 36) / 2
            self._tile(x + 12, ty, color, icon_name)
            self.text(x + 58, ty + 15, title, size=title_size, weight=700)
            self.lines(x + 58, ty + 31, subs, size=10.5)
            if chips:
                self.chips(x + 58, y + h - 25, chips)
        if badge:
            width = len(badge) * 6.2 + 12
            self.pill(x + w - width - 8, y + 8, badge, color, solid=True, size=9.5)
        return n

    def _tile(self, x, y, color, icon_name):
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="36" height="36" rx="10" fill="{color}" '
            f'fill-opacity="0.12"/>'
        )
        if icon_name:
            self.parts.append(icon(icon_name, x + 7, y + 7, 22))

    def _marker(self, color: str) -> str:
        mid = "m" + color.lstrip("#")
        self.markers[mid] = color
        return mid

    def path(self, pts, color=LINE, width=1.6, dashed=False, end=True, start=False,
             label=None, seg=None, radius=10, label_color=None, back=True):
        d = _rounded(pts, radius)
        attrs = f'fill="none" stroke="{color}" stroke-width="{width}" stroke-linecap="round"'
        if dashed:
            attrs += ' stroke-dasharray="6 5"'
        if end:
            attrs += f' marker-end="url(#{self._marker(color)})"'
        if start:
            attrs += f' marker-start="url(#{self._marker(color)}s)"'
            self.markers[self._marker(color) + "s"] = color
        (self.back if back else self.parts).append(f'<path d="{d}" {attrs}/>')
        if label:
            i = seg if seg is not None else (len(pts) - 2) // 2
            (x1, y1), (x2, y2) = pts[i], pts[i + 1]
            self.label((x1 + x2) / 2, (y1 + y2) / 2, label, label_color or "#334155")

    def label(self, x, y, s, color="#334155", size=10.5):
        width = len(s) * size * 0.56 + 14
        self.parts.append(
            f'<rect x="{x - width / 2:.1f}" y="{y - 10}" width="{width:.1f}" height="20" rx="10" '
            f'fill="#ffffff" stroke="#cbd5e1" stroke-width="1"/>'
        )
        self.text(x, y + 4, s, size=size, color=color, weight=600, anchor="middle")

    def bus(self, x1, x2, y, color, label=None, label_y=None, width=4):
        self.back.append(
            f'<line x1="{x1}" y1="{y}" x2="{x2}" y2="{y}" stroke="{color}" '
            f'stroke-width="{width}" stroke-linecap="round"/>'
        )
        if label:
            self.text(x1, label_y if label_y is not None else y - 10, label, size=11.5,
                      color=color, weight=700, back=True)

    def drop(self, x, y1, y2, color, dashed=False):
        dash = ' stroke-dasharray="5 4"' if dashed else ""
        self.back.append(
            f'<line x1="{x}" y1="{y1}" x2="{x}" y2="{y2}" stroke="{color}" stroke-width="2"{dash}/>'
        )
        self.back.append(f'<circle cx="{x}" cy="{y1}" r="4.5" fill="#fff" stroke="{color}" '
                         f'stroke-width="2.2"/>')

    def circle_step(self, x, y, n, color, r=17):
        self.parts.append(f'<circle cx="{x}" cy="{y}" r="{r}" fill="{color}"/>')
        self.text(x, y + 5, str(n), size=14, color="#ffffff", weight=800, anchor="middle")

    # --- rendu ------------------------------------------------------------------
    def render(self) -> str:
        defs = [
            '<filter id="sh" x="-10%" y="-10%" width="120%" height="130%">'
            '<feDropShadow dx="0" dy="1.5" stdDeviation="2.2" flood-color="#0f172a" '
            'flood-opacity="0.08"/></filter>',
            '<pattern id="dots" width="18" height="18" patternUnits="userSpaceOnUse">'
            '<circle cx="1.2" cy="1.2" r="1.1" fill="#cbd5e1"/></pattern>',
        ]
        for mid, color in self.markers.items():
            if mid.endswith("s"):
                shape = '<path d="M9 1L1 5l8 4z"/>'
            else:
                shape = '<path d="M1 1l8 4-8 4z"/>'
            defs.append(
                f'<marker id="{mid}" viewBox="0 0 10 10" refX="5" refY="5" markerWidth="9" '
                f'markerHeight="9" orient="auto"><g fill="{color}">{shape}</g></marker>'
            )
        grid = (
            f'<rect width="{self.w}" height="{self.h}" rx="14" fill="#f8fafc"/>'
            f'<rect width="{self.w}" height="{self.h}" rx="14" fill="url(#dots)"/>'
            if self.grid
            else ""
        )
        return (
            f'<svg class="diagram" viewBox="0 0 {self.w} {self.h}" '
            f'xmlns="http://www.w3.org/2000/svg" font-family="{SANS}">'
            f"<defs>{''.join(defs)}</defs>{grid}{''.join(self.back)}{''.join(self.parts)}</svg>"
        )


def _rounded(pts, r):
    """Polyligne aux angles arrondis (style tableau blanc)."""
    if len(pts) < 3:
        (x1, y1), (x2, y2) = pts
        return f"M{x1:.1f} {y1:.1f} L{x2:.1f} {y2:.1f}"
    d = [f"M{pts[0][0]:.1f} {pts[0][1]:.1f}"]
    for i in range(1, len(pts) - 1):
        (x0, y0), (x1, y1), (x2, y2) = pts[i - 1], pts[i], pts[i + 1]
        la = max(abs(x1 - x0), abs(y1 - y0)) or 1
        lb = max(abs(x2 - x1), abs(y2 - y1)) or 1
        ra, rb = min(r, la / 2), min(r, lb / 2)
        ax, ay = x1 - (x1 - x0) / la * ra, y1 - (y1 - y0) / la * ra
        bx, by = x1 + (x2 - x1) / lb * rb, y1 + (y2 - y1) / lb * rb
        d.append(f"L{ax:.1f} {ay:.1f} Q{x1:.1f} {y1:.1f} {bx:.1f} {by:.1f}")
    d.append(f"L{pts[-1][0]:.1f} {pts[-1][1]:.1f}")
    return " ".join(d)


# =============================================================================
# Schémas
# =============================================================================


def architecture() -> str:
    """Les 10 VMs et les 3 réseaux."""
    c = Canvas(1040, 600)
    # Réseau surveillé
    c.bus(40, 830, 64, ROSE, "Réseau surveillé · 192.168.10.0/24 · segment isolé, sans l'hôte",
          label_y=46)
    row1 = [
        ("Kali", ["attaquant · scénarios"], "kalilinux", None,
         [("10.10", ROSE), ("99.210", VIOLET)],
         "L1·L6", False),
        ("Cible", ["DVWA · auditd · agent"], "target", ROSE,
         [("10.20", ROSE), ("20.20", BLUE), ("99.120", VIOLET)], "L1·L3", True),
        ("Leurre backup01", ["Cowrie · jetons pièges"], "cowrie", PINK,
         [("10.30", ROSE), ("20.21", BLUE), ("99.121", VIOLET)], "L9", True),
        ("Sonde", ["Suricata · Zeek"], "suricata", CYAN,
         [("capture", ROSE), ("20.11", BLUE), ("99.111", VIOLET)], "L2", True),
    ]
    nodes1 = []
    for i, (title, sub, ico, col, chips, badge, _soc) in enumerate(row1):
        x = 40 + i * 205
        n = c.node(x, 112, 180, 112, title, sub, ico, col or SKY, chips, badge, layout="v")
        nodes1.append(n)
        c.drop(n.cx, 64, 112, ROSE, dashed=(title == "Sonde"))
    c.label(nodes1[3].cx + 58, 88, "copie du trafic", ROSE)
    # Encadré NAT
    c.zone(866, 30, 154, 196, None, SLATE, dashed=True, opacity=0.04)
    c.parts.append(icon("globe", 925, 44, 34, SLATE))
    c.lines(943, 104, ["NAT VMware", "Internet pour", "l'installation", "seulement :", "coupé par",
                       "« lab isolate »"], size=11, color=INK, anchor="middle")
    # Réseau SOC
    c.bus(20, 1020, 286, BLUE, "Réseau SOC · 192.168.20.0/24 · interfaces web ouvertes à l'hôte",
          label_y=276)
    for n, dx in zip(nodes1[1:], (0, 60, 0), strict=True):
        c.drop(n.cx + dx, 286, n.y + n.h, BLUE)
    row2 = [
        ("Hôte Windows", ["navigateur", "CLI « lab »"], "windows", SKY,
         [("20.1", BLUE), ("99.1", VIOLET)], None),
        ("Contrôleur", ["Ansible · heure", "AC du labo"], "ansible", None,
         [("20.5", BLUE), ("99.5", VIOLET)], "L1"),
        ("Wazuh", ["manager · API", "règles 1001xx"], "wazuh", BLUE,
         [("20.10", BLUE), ("99.110", VIOLET)], "L3"),
        ("Splunk", ["SIEM · 8 index", "24 recherches"], "splunk", None,
         [("20.30", BLUE), ("99.130", VIOLET)], "L4"),
        ("Grafana", ["6 tableaux", "de bord"], "grafana", None,
         [("20.40", BLUE), ("99.140", VIOLET)], "L5"),
        ("IRIS · responder", ["cas d'incident", "réponse auto"], "iris", VIOLET,
         [("20.50", BLUE), ("99.150", VIOLET)], "L7"),
        ("MISP", ["renseignement", "indicateurs"], "misp", PINK,
         [("20.60", BLUE), ("99.160", VIOLET)], "L9"),
    ]
    nodes2 = []
    for i, (title, sub, ico, col, chips, badge) in enumerate(row2):
        x = 20 + i * 145
        n = c.node(x, 330, 132, 136, title, sub, ico, col or SKY, chips, badge, layout="v")
        nodes2.append(n)
        c.drop(n.cx, 286, 330, BLUE)
    # Administration
    c.zone(20, 500, 1000, 82, None, VIOLET, dashed=True, opacity=0.06)
    c.parts.append(icon("lock", 36, 520, 20, VIOLET))
    c.text(64, 535, "Réseau d'administration · 192.168.99.0/24", size=12.5, color=VIOLET,
           weight=700)
    c.text(64, 556, "Toutes les VMs y ont une adresse (puces violettes) : Ansible s'y connecte "
           "en SSH depuis le contrôleur, et « lab » depuis l'hôte.", size=11, color=MUTED)
    for n in nodes2[:2]:
        c.path([n.bottom, (n.cx, 500)], VIOLET, dashed=True, end=True)
    return c.render()


def data_flow() -> str:
    """De l'attaque à l'écran : capteurs → collecte → Splunk → analyse → restitution."""
    c = Canvas(1040, 500)
    heads = [(85, "ATTAQUE", ROSE), (262, "CAPTEURS", CYAN), (437, "COLLECTE", SLATE),
             (612, "SIEM", AMBER), (792, "ANALYSE", INDIGO), (962, "RESTITUTION", VIOLET)]
    for x, label, color in heads:
        c.text(x, 26, label, size=11, color=color, weight=800, anchor="middle")
    kali = c.node(15, 186, 140, 132, "Kali", ["14 scénarios", "S1–S5 · X1–X9"], "kalilinux",
                  ROSE, layout="v")
    sensors = [
        ("Suricata", "signatures · eve.json", "suricata", CYAN),
        ("Zeek", "métadonnées · notices", "zeek", TEAL),
        ("Wazuh + auditd", "journaux · FIM · règles", "wazuh", BLUE),
        ("Cowrie", "leurre SSH / Telnet", "cowrie", PINK),
        ("MISP", "indicateurs (IOC)", "misp", PINK),
    ]
    snodes = []
    for i, (t, s, ico, col) in enumerate(sensors):
        snodes.append(c.node(185, 46 + i * 88, 158, 66, t, s, ico, col, title_size=12.5))
    # Kali → capteurs (crochet)
    c.path([kali.right, (170, kali.cy)], ROSE, end=False)
    c.back.append(f'<line x1="170" y1="{snodes[0].cy}" x2="170" y2="{snodes[3].cy}" '
                  f'stroke="{ROSE}" stroke-width="1.6"/>')
    for n in snodes[:4]:
        c.path([(170, n.cy), n.left], ROSE)
    uf = c.node(372, 160, 130, 150, "Forwarders", ["Splunk UF", "TLS mutuel", "port 9997"],
                "splunk", SLATE, layout="v")
    c.back.append(f'<line x1="358" y1="{snodes[0].cy}" x2="358" y2="{snodes[3].cy}" '
                  f'stroke="{LINE}" stroke-width="1.6"/>')
    for n in snodes[:4]:
        c.path([n.right, (358, n.cy)], LINE, end=False)
    c.path([(358, uf.cy), uf.left], LINE)
    splunk = c.node(532, 46, 160, 418, "Splunk", ["8 index"], "splunk", AMBER, layout="v")
    for i, idx in enumerate(["nids_suricata", "nids_zeek", "hids_wazuh", "deception", "cti",
                             "soar", "purple", "soc_risk"]):
        c.pill(splunk.cx, 150 + i * 36, idx, AMBER, anchor="middle", size=10.5)
    c.path([uf.right, (532, uf.cy)], LINE, label="TLS")
    c.path([snodes[4].right, (430, snodes[4].cy), (532, snodes[4].cy)], PINK, dashed=True,
           label="exports IOC", seg=0)
    analysis = [
        ("TA-soc-lab", "champs normalisés", "list", INDIGO),
        ("24 recherches", "11 alertes · 2 corrél.", "bell", AMBER),
        ("Score de risque", "SOC-RSK-01", "gauge", ORANGE),
        ("ATT&CK", "43 correspondances", "attack", ROSE),
        ("Sigma", "5 règles → SPL", "sigma", VIOLET),
    ]
    anodes = [c.node(722, 46 + i * 88, 150, 66, t, s, ico, col, title_size=12.5)
              for i, (t, s, ico, col) in enumerate(analysis)]
    c.back.append(f'<line x1="708" y1="{anodes[0].cy}" x2="708" y2="{anodes[4].cy}" '
                  f'stroke="{LINE}" stroke-width="1.6"/>')
    c.path([(692, 255), (708, 255)], LINE, end=False)
    for n in anodes:
        c.path([(708, n.cy), n.left], LINE)
    outs = [
        ("Grafana", "6 tableaux de bord", "grafana", ORANGE),
        ("soc-responder", "alerte → IRIS + blocage", "fastapi", VIOLET),
        ("Registre L4", "Markdown · CSV", "file", INDIGO),
        ("ATT&CK Navigator", "couche de couverture", "attack", ROSE),
    ]
    onodes = [c.node(898, 50 + i * 108, 136, 96, t, s, ico, col, title_size=12, layout="v")
              for i, (t, s, ico, col) in enumerate(outs)]
    c.back.append(f'<line x1="886" y1="{onodes[0].cy}" x2="886" y2="{onodes[3].cy}" '
                  f'stroke="{LINE}" stroke-width="1.6"/>')
    c.path([(872, 255), (886, 255)], LINE, end=False)
    for n in onodes:
        c.path([(886, n.cy), n.left], LINE)
    return c.render()


def automation() -> str:
    """Une commande, tout le laboratoire."""
    c = Canvas(1040, 330)
    steps = [
        ("« lab up »", ["une commande", "sur l'hôte"], "terminal", SKY),
        ("Magasin", ["images et paquets", "SHA-256 vérifiés"], "database", AMBER),
        ("Vagrant", ["10 VMs", "3 réseaux"], "vagrant", None),
        ("VMware", ["Workstation", "segment isolé"], "vmware", None),
        ("Contrôleur", ["Ansible épinglé", "inventaire dynamique"], "ansible", None),
        ("« lab verify »", ["10 vérifications", "automatiques"], "check", EMERALD),
    ]
    nodes = []
    for i, (t, s, ico, col) in enumerate(steps):
        x = 14 + i * 172
        nodes.append(c.node(x, 40, 150, 130, t, s, ico, col or INDIGO, layout="v"))
        c.circle_step(x + 18, 40, i + 1, INDIGO, r=13)
    for a, b in zip(nodes, nodes[1:], strict=False):
        c.path([a.right, b.left], INDIGO)
    cfg = c.node(300, 222, 440, 84, "config/lab.yml : source unique de vérité",
                 "VMs · adresses · matrice des flux (pare-feu) · lots activés · réglages",
                 "file", INDIGO)
    c.path([(cfg.x + 60, cfg.y), (nodes[2].cx, 196), (nodes[2].cx, 170)], INDIGO, dashed=True)
    c.path([(cfg.x + cfg.w - 60, cfg.y), (nodes[4].cx, 196), (nodes[4].cx, 170)], INDIGO,
           dashed=True)
    c.zone(20, 222, 250, 84, None, VIOLET, dashed=True, opacity=0.05)
    c.parts.append(icon("key", 34, 236, 22, VIOLET))
    c.lines(64, 248, ["Secrets générés sur place", "(.lab/secrets, jamais dans Git)",
                      "AC du labo : TLS partout"], size=11, color=INK)
    c.zone(770, 222, 250, 84, None, EMERALD, dashed=True, opacity=0.05)
    c.parts.append(icon("loop", 784, 236, 22, EMERALD))
    c.lines(814, 248, ["Rejouable : 2e passage", "sans changement (changed=0)",
                       "versions épinglées"], size=11, color=INK)
    return c.render()


def attack_chain() -> str:
    """« lab attack » : enchaînement de sécurité."""
    c = Canvas(1040, 270)
    steps = [
        ("Périmètre", ["VMs réellement", "démarrées"], "server", SLATE),
        ("Isolement", ["NAT coupé", "liste blanche Kali"], "plug", ROSE),
        ("Instantané", ["« pre-attack »", "de chaque VM"], "camera", AMBER),
        ("Preuve", ["JSON vérifié", "fermé par défaut"], "check", EMERALD),
        ("Verrou", [".lab/attack.lock", "NAT bloqué"], "lock", VIOLET),
        ("Scénarios", ["mesure Splunk", "délai, latence"], "flame", ROSE),
        ("Rapports", ["registre L4", "couche ATT&CK"], "file", INDIGO),
    ]
    nodes = []
    for i, (t, s, ico, col) in enumerate(steps):
        x = 10 + i * 147
        nodes.append(c.node(x, 52, 130, 128, t, s, ico, col, layout="v"))
        c.circle_step(x + 16, 52, i + 1, col, r=13)
    for a, b in zip(nodes, nodes[1:], strict=False):
        c.path([a.right, b.left], LINE)
    sc = nodes[5]
    c.path([(sc.x + 30, sc.y + sc.h), (sc.x + 30, 222), (nodes[3].cx, 222),
            (nodes[3].cx, nodes[3].y + nodes[3].h)], EMERALD, dashed=True,
           label="avant CHAQUE scénario : isolement revérifié", seg=1)
    c.text(520, 258, "Au moindre doute (VM injoignable, NAT actif, preuve ancienne) : "
           "aucune attaque n'est lancée.", size=11.5, color=MUTED, anchor="middle")
    return c.render()


def response_sequence() -> str:
    """Lot 7 : de l'alerte au blocage, en séquence."""
    c = Canvas(1040, 470)
    lanes = [
        ("Splunk", "splunk", None),
        ("soc-responder", "fastapi", None),
        ("DFIR-IRIS", "iris", VIOLET),
        ("Manager Wazuh", "wazuh", BLUE),
        ("Agent (cible)", "target", ROSE),
        ("Kali", "kalilinux", None),
    ]
    xs = [90 + i * 172 for i in range(len(lanes))]
    for x, (t, ico, col) in zip(xs, lanes, strict=True):
        c.node(x - 72, 14, 144, 52, t, None, ico, col or SKY, title_size=12)
        c.back.append(f'<line x1="{x}" y1="66" x2="{x}" y2="452" stroke="#cbd5e1" '
                      f'stroke-width="1.5" stroke-dasharray="4 4"/>')
    msgs = [
        (0, 1, 100, "alerte SOC-ALR-02 · POST /hooks (jeton en en-tête)", AMBER),
        (1, 1, 140, "garde-fous : IPv4, réseaux protégés, machines défendues, doublons", VIOLET),
        (1, 0, 196, "enrichissement : autres événements de la source", LINE),
        (1, 2, 240, "alerte / cas d'incident", VIOLET),
        (1, 3, 284, "PUT /active-response  !lab-block add <ip> 300", BLUE),
        (3, 4, 328, "commande de réponse active", BLUE),
        (4, 5, 372, "nftables : IP bloquée 300 s", ROSE),
        (1, 0, 420, "audit (index soar) → MTTD / MTTR", AMBER),
    ]
    for a, b, y, text, color in msgs:
        if a == b:
            x = xs[a]
            c.path([(x, y - 14), (x + 46, y - 14), (x + 46, y + 8), (x + 4, y + 8)], color)
            c.text(x + 56, y - 2, text, size=11, color=INK, weight=600)
            continue
        x1, x2 = xs[a], xs[b]
        pad = 6 if x2 > x1 else -6
        c.path([(x1 + pad, y), (x2 - pad, y)], color)
        c.label((x1 + x2) / 2, y - 14, text)
    c.text(xs[5], 405, "bloqué", size=12, color=ROSE, weight=800, anchor="middle")
    c.parts.append(icon("lock", xs[5] - 11, 412, 22, ROSE))
    c.zone(xs[1] - 70, 438, 470, 26, None, SLATE, dashed=True, opacity=0.04, rx=13)
    c.text(xs[1] - 58, 455, "Mode « dry-run » : tout est fait et audité, sauf le blocage.",
           size=11, color=MUTED, weight=600)
    return c.render()


def deception_cti() -> str:
    """Lot 9 : leurre, jetons pièges et renseignement."""
    c = Canvas(1040, 420)
    kali = c.node(20, 150, 150, 120, "Kali", ["attaquant"], "kalilinux", ROSE, layout="v")
    c.zone(220, 20, 420, 200, "Leurre backup01 · 192.168.10.30", PINK, "cowrie")
    redir = c.node(240, 66, 170, 70, "Redirection nft", ["22 → 2222 · 23 → 2223"], "network",
                   PINK, title_size=12)
    cow = c.node(440, 66, 180, 70, "Cowrie 3.1.8", ["faux SSH / Telnet"], "cowrie", PINK,
                 title_size=12)
    c.path([redir.right, cow.left], PINK)
    c.lines(240, 168, ["Compte appât « backup » accepté : chaque commande",
                       "tapée est journalisée (index deception)."], size=11, color=INK)
    c.zone(220, 240, 420, 160, "Cible · jetons pièges", ROSE, "key")
    c.lines(240, 292, ["Fausse clé AWS  AKIALAB…  (auditd : honeytoken)",
                       "Fichier .env : identifiants « backup » → leurre",
                       "Lecture ou usage = alerte quasi sans faux positif",
                       "(Wazuh 100105, Suricata 1000009, SOC-ALR-08)"], size=11, color=INK)
    c.path([kali.right, (200, kali.cy), (200, redir.cy), redir.left], ROSE, label="SSH", seg=1)
    c.path([(200, kali.cy), (200, 320), (220, 320)], ROSE, end=True)
    misp = c.node(700, 30, 320, 92, "MISP 2.5.53", ["événement « campagne du labo » :",
                                                    "domaine C2 · empreinte de l'implant"],
                  "misp", PINK)
    exports = [
        ("Zeek", "misp.intel", "zeek", TEAL),
        ("Suricata", "misp.rules", "suricata", CYAN),
        ("Splunk", "lookup misp_ioc", "splunk", None),
    ]
    enodes = []
    for i, (t, s, ico, col) in enumerate(exports):
        enodes.append(c.node(700 + i * 110, 170, 100, 104, t, s, ico, col or AMBER, layout="v",
                             title_size=12))
    for n in enodes:
        c.path([(n.cx, misp.y + misp.h), (n.cx, n.y)], PINK, dashed=True)
    alert = c.node(760, 318, 200, 70, "SOC-ALR-10", ["indicateur connu observé"], "bell", AMBER)
    for n in enodes:
        c.path([(n.cx, n.y + n.h), (n.cx, 300), (alert.cx, 300), (alert.cx, alert.y)], AMBER,
               end=n is enodes[1])
    return c.render()


def purple_ci() -> str:
    """Lot 8 : boucle purple team et intégration continue."""
    c = Canvas(1040, 380)
    c.zone(12, 12, 560, 356, "Boucle purple team (python -m purple)", VIOLET, "flask")
    pts = [(292, 96), (466, 200), (292, 304), (118, 200)]
    loop = [
        ("Scénario YAML", ["validé : cibles du labo,", "trafic borné"], "file", INDIGO),
        ("Exécution", ["SSH vers Kali / cible", "t0 = horloge du labo"], "terminal", ROSE),
        ("Mesure", ["recherche Splunk répétée", "délai · latence"], "gauge", AMBER),
        ("Résultats", ["index purple · registre", "couche ATT&CK"], "chart", EMERALD),
    ]
    nodes = []
    for (cx, cy), (t, s, ico, col) in zip(pts, loop, strict=True):
        nodes.append(c.node(cx - 96, cy - 40, 192, 80, t, s, ico, col, title_size=12.5))
    c.path([(nodes[0].x + nodes[0].w, nodes[0].cy), (nodes[1].cx, nodes[0].cy),
            (nodes[1].cx, nodes[1].y)], VIOLET)
    c.path([(nodes[1].cx, nodes[1].y + nodes[1].h), (nodes[1].cx, nodes[2].cy),
            (nodes[2].x + nodes[2].w, nodes[2].cy)], VIOLET)
    c.path([(nodes[2].x, nodes[2].cy), (nodes[3].cx, nodes[2].cy),
            (nodes[3].cx, nodes[3].y + nodes[3].h)], VIOLET)
    c.path([(nodes[3].cx, nodes[3].y), (nodes[3].cx, nodes[0].cy), (nodes[0].x, nodes[0].cy)],
           VIOLET)
    c.text(292, 196, "scénario bénin d'abord", size=11, color=VIOLET, weight=700, anchor="middle")
    c.text(292, 212, "= mesure des faux positifs", size=10.5, color=MUTED, anchor="middle")
    c.zone(600, 12, 428, 356, "Intégration continue (GitHub Actions)", BLUE, "githubactions")
    jobs = [
        ("Qualité et tests", "yamllint · ansible-lint · ruff · pytest", "pytest", None),
        ("Scripts Windows", "PSScriptAnalyzer", "windows", SKY),
        ("Rejeu des détections", "Suricata · Zeek · Wazuh logtest · Sigma", "suricata", CYAN),
        ("soc-responder", "tests du service (FastAPI)", "fastapi", None),
    ]
    for i, (t, s, ico, col) in enumerate(jobs):
        n = c.node(620, 56 + i * 76, 388, 62, t, s, ico, col or BLUE, title_size=12.5)
        c.parts.append(icon("check", n.x + n.w - 34, n.y + 19, 22, EMERALD))
    return c.render()


def overview_pillars() -> str:
    """Bandeau : attaquer → détecter → répondre → mesurer."""
    c = Canvas(1040, 150, grid=False)
    items = [
        ("Attaquer", "14 scénarios reproductibles, en isolement prouvé", "flame", ROSE),
        ("Détecter", "réseau, hôte, leurre, renseignement → Splunk", "zeek", CYAN),
        ("Répondre", "cas IRIS et blocage automatique encadré", "shield", VIOLET),
        ("Mesurer", "délai de détection, MTTR, couverture ATT&CK", "gauge", EMERALD),
    ]
    nodes = []
    for i, (t, s, ico, col) in enumerate(items):
        x = 6 + i * 262
        words = s.split(" ")
        row, rows = "", []
        for w in words:
            if len(row) + len(w) > 26:
                rows.append(row.strip())
                row = ""
            row += w + " "
        rows.append(row.strip())
        nodes.append(c.node(x, 16, 238, 116, t, [""], ico, col, title_size=15))
        c.lines(x + 18, 76, rows, size=11.5, color=INK)
    for a, b in zip(nodes, nodes[1:], strict=False):
        c.path([a.right, b.left], LINE)
    return c.render()


def kill_chain() -> str:
    """Les 14 scénarios rangés par tactique ATT&CK, dans l'ordre d'une intrusion (2 rangées)."""
    c = Canvas(1040, 640)
    tactics = [
        ("Reconnaissance", ROSE, [("S1", "T1046"), ("S3", "T1595")]),
        ("Accès initial", ORANGE, [("S3", "T1190")]),
        ("Identifiants", AMBER, [("S2", "T1110.001"), ("X7", "T1110.003"), ("X8", "T1552.001")]),
        ("Persistance", EMERALD, [("S4", "T1136.001"), ("X1", "T1098.004")]),
        ("Exécution", TEAL, [("X2", "T1059.004"), ("X3", "T1105")]),
        ("Privilèges", CYAN, [("X4", "T1548.001"), ("X5", "T1003.008")]),
        ("Évasion", BLUE, [("X6", "T1070.002")]),
        ("Mouvement latéral", VIOLET, [("X9", "T1021.004")]),
        ("Impact", PINK, [("S5", "T1498.001")]),
    ]
    w = 1040 / 5
    for row, items_row in enumerate((tactics[:5], tactics[5:])):
        top = 40 + row * 300
        c.path([(14, top - 18), (1026 if row == 0 else 4 * w - 14, top - 18)], LINE, width=2)
        for i, (name, color, items) in enumerate(items_row):
            x = i * w + 8
            c.zone(x, top, w - 16, 262, None, color, dashed=False, opacity=0.06, rx=14)
            c.parts.append(f'<rect x="{x}" y="{top}" width="{w - 16:.1f}" height="42" rx="14" fill="{color}"/>')
            c.text(x + (w - 16) / 2, top + 27, name, size=15, color="#ffffff", weight=700, anchor="middle")
            for j, (sid, tech) in enumerate(items):
                y = top + 56 + j * 68
                c.parts.append(
                    f'<rect x="{x + 12:.1f}" y="{y}" width="{w - 40:.1f}" height="58" rx="11" '
                    f'fill="#ffffff" stroke="#e2e8f0" filter="url(#sh)"/>'
                )
                c.text(x + (w - 16) / 2, y + 25, sid, size=19, color=INK, weight=800, anchor="middle")
                c.pill(x + (w - 16) / 2, y + 32, tech, color, anchor="middle", size=11.5)
    c.text(4 * w + w / 2, 340 + 130, "→ de la reconnaissance", size=14, color=MUTED, anchor="middle")
    c.text(4 * w + w / 2, 340 + 152, "à l'impact", size=14, color=MUTED, anchor="middle")
    return c.render()


def correlation() -> str:
    """Corrélations : une même source vue par plusieurs outils."""
    c = Canvas(1040, 300)
    src = [
        ("Scan détecté", ["Suricata 1000001", "Zeek Port_Scan"], "suricata", CYAN),
        ("Brute force SSH", ["Suricata 1000007 · Zeek", "Wazuh 100100"], "wazuh", BLUE),
        ("Activité sur l'hôte", ["Wazuh 1001xx · auditd", "persistance, privilèges"], "target", ROSE),
    ]
    sn = [c.node(16, 20 + i * 94, 250, 78, t, s, ico, col, title_size=12.5)
          for i, (t, s, ico, col) in enumerate(src)]
    cor = c.node(376, 30, 280, 92, "SOC-COR-01", ["même source : scan PUIS brute force", "dans la fenêtre de temps"],
                 "bell", AMBER, title_size=13)
    risk = c.node(376, 168, 280, 112, "Score de risque (SOC-RSK-01)",
                  ["points par détection et par source", "SOC-COR-02 : ≥ 2 tactiques et",
                   "≥ 2 techniques distinctes"], "gauge", ORANGE, title_size=12.5)
    for n in sn[:2]:
        c.path([n.right, (330, n.cy), (330, cor.cy), cor.left], AMBER)
    for n in sn:
        c.path([n.right, (316, n.cy), (316, risk.cy), risk.left], ORANGE, dashed=True)
    out = [
        ("soc-responder", ["cas IRIS + blocage"], "fastapi", VIOLET),
        ("Grafana", ["Vue d'ensemble · risque"], "grafana", None),
        ("Registre L4", ["détections mesurées"], "file", INDIGO),
    ]
    on = [c.node(770, 20 + i * 94, 250, 78, t, s, ico, col or ORANGE, title_size=12.5)
          for i, (t, s, ico, col) in enumerate(out)]
    c.path([cor.right, (720, cor.cy), (720, on[0].cy), on[0].left], VIOLET, label="alerte")
    c.path([risk.right, (720, risk.cy), (720, on[1].cy), on[1].left], ORANGE)
    c.path([(720, on[1].cy), (720, on[2].cy), on[2].left], ORANGE)
    return c.render()


def target_zoom() -> str:
    """Zoom sur le serveur cible : services, sources de journaux, HIDS, pare-feu."""
    c = Canvas(1040, 400)
    kali = c.node(14, 120, 120, 110, "Kali", ["attaques"], "kalilinux", ROSE, layout="v")
    c.zone(160, 14, 560, 340, "Serveur cible · 192.168.10.20", ROSE, "target")
    svc = [("SSH", "port 22", "terminal"), ("Apache + DVWA", "port 80", "apache"),
           ("MariaDB", "locale", "database")]
    sv = [c.node(180, 56 + i * 76, 150, 62, t, s, ico, ROSE, title_size=12)
          for i, (t, s, ico) in enumerate(svc)]
    logs = [("auth.log", "SSH, sudo, comptes", "file"), ("access.log", "requêtes web", "file"),
            ("audit.log", "auditd : 10 clés", "shield"), ("FIM", "/etc · /var/www · .ssh", "check")]
    ln = [c.node(360, 46 + i * 62, 170, 52, t, s, ico, AMBER, title_size=11.5)
          for i, (t, s, ico) in enumerate(logs)]
    for a, b in ((sv[0], ln[0]), (sv[1], ln[1])):
        c.path([a.right, b.left], LINE)
    agent = c.node(560, 92, 140, 120, "Agent Wazuh", ["4.14.11", "HIDS"], "wazuh", BLUE, layout="v")
    for n in ln:
        c.path([n.right, (545, n.cy), (545, agent.cy), agent.left], BLUE)
    for n in sv:
        c.path([(kali.x + kali.w, kali.cy), (152, kali.cy), (152, n.cy), n.left], ROSE)
    c.zone(176, 304, 528, 36, None, INDIGO, dashed=False, opacity=0.10, rx=10)
    c.parts.append(icon("shield", 188, 312, 20, INDIGO))
    c.text(214, 327, "Pare-feu nftables (Netfilter) : seuls les flux de la matrice · table lab_block "
           "(blocage 300 s)", size=11, color=INDIGO, weight=650)
    mgr = c.node(760, 40, 260, 86, "Manager Wazuh", ["règles du projet 100100–100122", "alertes JSON"],
                 "wazuh", BLUE, title_size=12.5)
    spl = c.node(760, 200, 260, 86, "Splunk", ["index hids_wazuh", "via forwarder TLS"], "splunk", AMBER,
                 title_size=12.5)
    c.path([agent.right, (735, agent.cy), (735, mgr.cy), mgr.left], BLUE, label="1514 TLS", seg=1)
    c.path([(mgr.cx, mgr.y + mgr.h), (spl.cx, spl.y)], AMBER)
    c.path([(mgr.x + 40, mgr.y + mgr.h), (mgr.x + 40, 380), (450, 380), (450, 340)], VIOLET,
           dashed=True, label="réponse active lab-block", seg=1)
    return c.render()


ALL = {
    "architecture": architecture,
    "data_flow": data_flow,
    "automation": automation,
    "attack_chain": attack_chain,
    "response": response_sequence,
    "deception": deception_cti,
    "purple": purple_ci,
    "pillars": overview_pillars,
    "kill_chain": kill_chain,
    "correlation": correlation,
    "target_zoom": target_zoom,
}
