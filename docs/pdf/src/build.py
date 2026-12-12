"""Construit les deux PDF du projet à partir des modèles HTML.

    python docs/pdf/src/build.py            # les deux documents
    python docs/pdf/src/build.py --html     # HTML seulement (pas d'impression)

Impression par Microsoft Edge (ou Chrome) sans interface : aucune
dépendance à installer en dehors de Jinja2 et PyYAML.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

import jinja2
import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import diagrams  # noqa: E402
import icons  # noqa: E402

REPO = HERE.parents[2]
OUT = HERE.parent
BUILD = HERE / "build"
BROWSERS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "msedge",
    "google-chrome",
    "chromium",
]

LOTS = [
    {"n": 1, "title": "Plateforme et automatisation", "color": "#6366f1", "ext": False,
     "tools": "Vagrant, Ansible, nftables, AC TLS, isolement"},
    {"n": 2, "title": "Détection réseau (NIDS)", "color": "#06b6d4", "ext": False,
     "tools": "Suricata, Zeek, sonde en écoute"},
    {"n": 3, "title": "Détection hôte (HIDS)", "color": "#3b82f6", "ext": False,
     "tools": "Wazuh, auditd, intégrité des fichiers"},
    {"n": 4, "title": "SIEM", "color": "#f59e0b", "ext": False,
     "tools": "Splunk, normalisation, corrélations"},
    {"n": 5, "title": "Tableaux de bord", "color": "#f97316", "ext": False,
     "tools": "Grafana, 6 tableaux"},
    {"n": 6, "title": "Attaques et registre des tests", "color": "#f43f5e", "ext": False,
     "tools": "Kali, scénarios, registre L4"},
    {"n": 7, "title": "Réponse automatisée", "color": "#8b5cf6", "ext": True,
     "tools": "DFIR-IRIS, soc-responder"},
    {"n": 8, "title": "Purple team et qualité", "color": "#a855f7", "ext": True,
     "tools": "mesure continue, CI, Sigma"},
    {"n": 9, "title": "Déception et renseignement", "color": "#ec4899", "ext": True,
     "tools": "Cowrie, jetons pièges, MISP"},
]

ROLES = {
    1: ["common", "lab_network", "chrony", "nftables", "lab_pki", "sensor_capture", "docker",
        "isolation", "target_web"],
    2: ["suricata", "zeek"],
    3: ["wazuh_manager", "wazuh_agent", "auditd"],
    4: ["splunk", "splunk_uf"],
    5: ["grafana"],
    6: ["kali"],
    7: ["iris", "soc_responder"],
    8: ["controller"],
    9: ["cowrie", "honeytokens", "misp", "misp_export"],
}

SOURCES = [
    {"key": "suricata", "label": "Suricata", "icon": "suricata", "color": "#06b6d4"},
    {"key": "zeek", "label": "Zeek", "icon": "zeek", "color": "#14b8a6"},
    {"key": "wazuh", "label": "Wazuh", "icon": "wazuh", "color": "#3b82f6"},
    {"key": "splunk", "label": "Corrélation", "icon": "splunk", "color": "#f59e0b"},
    {"key": "cowrie", "label": "Cowrie", "icon": "cowrie", "color": "#ec4899"},
]

TOOLS = [
    ("VMware Workstation", "17.6 / 25H2", "Hyperviseur : exécute les 10 VMs et le segment isolé.",
     "vmware", "#607078", "hôte", "lot 1"),
    ("Vagrant", "2.4.9", "Crée les VMs depuis config/lab.yml et les images du magasin.",
     "vagrant", "#1868F2", "hôte", "lot 1"),
    ("Ansible", "core 2.21.6", "Configure tout : 25 rôles, rejouables, versions épinglées.",
     "ansible", "#EE0000", "contrôleur", "lot 1"),
    ("nftables", "Ubuntu 24.04", "Pare-feu de chaque VM, généré depuis la matrice des flux.",
     "shield", "#6366f1", "toutes", "lot 1"),
    ("Kali Linux", "2026.2", "Attaquant : nmap, Hydra, Nikto, sqlmap, hping3.",
     "kalilinux", "#367BF0", "kali", "lot 6"),
    ("DVWA", "commit épinglé", "Application web volontairement vulnérable (cible).",
     "php", "#777BB4", "cible", "lot 1"),
    ("Suricata", "8.0", "IDS à signatures : ET Open + 12 règles maison.",
     "suricata", "#06b6d4", "sonde", "lot 2"),
    ("Zeek", "8.0.12", "Métadonnées réseau ; scripts maison : scan, brute force, web.",
     "zeek", "#14b8a6", "sonde", "lot 2"),
    ("Wazuh", "4.14.11", "HIDS : journaux, intégrité des fichiers, auditd, 17 règles maison.",
     "wazuh", "#3b82f6", "wazuh + agents", "lot 3"),
    ("Splunk Enterprise", "10.6.2", "SIEM : 8 index, normalisation, 24 recherches.",
     "splunk", "#65A637", "splunk", "lot 4"),
    ("Grafana", "13.3 + Infinity 4.1", "6 tableaux de bord alimentés par l'API Splunk.",
     "grafana", "#F46800", "grafana", "lot 5"),
    ("DFIR-IRIS", "2.4.29", "Gestion des incidents : alertes et cas ouverts automatiquement.",
     "iris", "#8b5cf6", "soar", "lot 7"),
    ("soc-responder", "FastAPI (maison)", "Playbooks de réponse, garde-fous, audit dans Splunk.",
     "fastapi", "#009688", "soar", "lot 7"),
    ("Cowrie", "3.1.8", "Leurre SSH/Telnet : enregistre identifiants et commandes.",
     "cowrie", "#ec4899", "leurre", "lot 9"),
    ("MISP", "2.5.53", "Plateforme d'indicateurs, exportés vers Zeek, Suricata, Splunk.",
     "misp", "#ec4899", "misp", "lot 9"),
    ("Sigma", "pySigma 2.1.2", "Règles de détection génériques, converties en SPL.",
     "sigma", "#8b5cf6", "CI", "lot 8"),
    ("GitHub Actions", "4 jobs", "Lint, tests, rejeu des règles sur captures et journaux.",
     "githubactions", "#2088FF", "GitHub", "lot 8"),
    ("Docker", "Compose v2", "Conteneurs d'IRIS, MISP, Cowrie et soc-responder.",
     "docker", "#2496ED", "soar · misp · leurre", "lots 7 · 9"),
]

QUESTIONS = [
    ("Pourquoi automatiser au lieu de créer les VMs à la main ?",
     "Reproductibilité : un autre PC reconstruit exactement le même laboratoire en une "
     "commande, chaque réglage est versionné dans Git, et un 2e passage ne change rien."),
    ("Comment être sûr que les attaques ne sortent pas du laboratoire ?",
     "NAT coupé, liste blanche de sortie sur Kali, preuve JSON vérifiée et fermée par défaut, "
     "revérifiée avant chaque scénario, et des scénarios limités aux 3 VMs du réseau surveillé."),
    ("Pourquoi Suricata ET Zeek ?",
     "Suricata reconnaît ce qui est connu (signatures). Zeek décrit le trafic (connexions, HTTP, "
     "SSH) et détecte des comportements par seuils : scan, brute force. Ils se complètent."),
    ("À quoi sert Wazuh si le réseau est déjà surveillé ?",
     "Il voit ce que le réseau ne voit pas : trafic chiffré (SSH), actions locales (création de "
     "compte, setuid, lecture de /etc/shadow), modification de fichiers."),
    ("Comment mesurez-vous l'efficacité du SOC ?",
     "Délai de détection = 1er événement − début de l'attaque ; latence d'ingestion ; MTTR ; "
     "faux positifs pendant le scénario bénin ; couverture ATT&CK dans le registre L4."),
    ("La réponse automatique peut-elle couper le SOC lui-même ?",
     "Non : réseaux SOC et administration protégés, machines défendues jamais bloquées, adresse "
     "IPv4 validée, blocage limité à 300 s sur la machine attaquée, mode dry-run, tout audité."),
    ("Pourquoi un leurre et des jetons pièges ?",
     "Personne n'a de raison légitime d'y toucher : toute interaction est une alerte quasi sans "
     "faux positif, et Cowrie enregistre ce que l'attaquant tape."),
    ("À quoi sert MISP ?",
     "Centraliser les indicateurs (domaine C2, empreinte d'un implant) et les diffuser "
     "automatiquement : Zeek (intel), Suricata (règles), Splunk (lookup) → alerte SOC-ALR-10."),
    ("Comment savez-vous que vos règles fonctionnent ?",
     "L'intégration continue rejoue des captures réseau et des journaux (Suricata, Zeek, "
     "Wazuh logtest, Sigma) ; « lab verify » et la campagne purple le vérifient en réel."),
    ("Où sont les mots de passe ?",
     "Générés sur chaque PC dans .lab/secrets, jamais dans Git ; TLS partout grâce à une "
     "autorité de certification propre au laboratoire."),
    ("Quelles sont les limites ?",
     "Tout tient sur un seul PC (≈ 18 Go de RAM), Splunk en licence d'essai, réponse limitée "
     "au blocage d'adresse, cibles Linux uniquement."),
    ("Que feriez-vous ensuite ?",
     "Ajouter une cible Windows (Sysmon), des playbooks de réponse supplémentaires, et "
     "intégrer les règles Sigma directement dans Splunk."),
]

GLOSSARY = [
    ("SOC", "#6366f1", "Centre opérationnel de sécurité : surveille, détecte et répond aux "
     "incidents."),
    ("SIEM", "#f59e0b", "Collecte et corrèle les journaux de toutes les sources (ici Splunk)."),
    ("NIDS", "#06b6d4", "Détection d'intrusion réseau : analyse le trafic (Suricata, Zeek)."),
    ("HIDS", "#3b82f6", "Détection d'intrusion sur l'hôte : journaux, fichiers, appels système "
     "(Wazuh)."),
    ("FIM", "#3b82f6", "Surveillance de l'intégrité des fichiers : alerte quand un fichier "
     "sensible change."),
    ("auditd", "#3b82f6", "Audit du noyau Linux : trace les appels système choisis (clés "
     "honeytoken, setuid…)."),
    ("SOAR", "#8b5cf6", "Orchestration et réponse automatisée (ici soc-responder + IRIS)."),
    ("CTI", "#ec4899", "Renseignement sur la menace : indicateurs partagés (ici MISP)."),
    ("IOC", "#ec4899", "Indicateur de compromission : adresse, domaine, empreinte de fichier."),
    ("MITRE ATT&CK", "#f43f5e", "Référentiel des techniques d'attaque (T1046, T1110…)."),
    ("MTTD / MTTR", "#10b981", "Délai moyen de détection / de réponse."),
    ("Purple team", "#a855f7", "Attaque (rouge) et défense (bleue) ensemble pour mesurer la "
     "détection."),
    ("Honeypot", "#ec4899", "Leurre : faux service qui attire et observe l'attaquant (Cowrie)."),
    ("Honeytoken", "#ec4899", "Donnée piège (fausse clé, faux mot de passe) : son usage trahit "
     "l'attaquant."),
    ("Sigma", "#8b5cf6", "Format de règle de détection indépendant du SIEM, converti en SPL."),
    ("Idempotent", "#6366f1", "Rejouable sans effet supplémentaire : un 2e passage ne change "
     "rien."),
    ("nftables", "#6366f1", "Pare-feu Linux ; ici généré depuis la matrice des flux."),
    ("Isolement", "#f43f5e", "NAT coupé, sorties de Kali bloquées, prouvé avant chaque "
     "attaque."),
]


TEAM = ["Nour Bribech", "Arij Chabouh", "Omar Zairi", "Emna Thouabtia"]
TEACHER = "Dr. Houcemeddine Hermassi"
YEAR = "2026 – 2027"

TOC = [
    ("1", "Introduction et objectifs", 3, "#6366f1"),
    ("2", "Architecture", 4, "#3b82f6"),
    ("3", "Automatisation et déploiement", 5, "#6366f1"),
    ("4", "Collecte et détection · serveur cible", 6, "#06b6d4"),
    ("5", "Corrélation et tableaux de bord", 8, "#f59e0b"),
    ("6", "Réalisation des attaques en sécurité", 9, "#f43f5e"),
    ("7", "Scénarios d'attaque et couverture", 10, "#06b6d4"),
    ("8", "Réponse automatisée", 12, "#8b5cf6"),
    ("9", "Déception et renseignement", 13, "#ec4899"),
    ("10", "Purple team et qualité", 14, "#a855f7"),
    ("11", "Résultats obtenus", 15, "#10b981"),
    ("", "Conclusion et perspectives", 16, "#10b981"),
]

REFERENCES = [
    ("MITRE ATT&CK", "https://attack.mitre.org"),
    ("Suricata", "https://docs.suricata.io"),
    ("Zeek", "https://docs.zeek.org"),
    ("Wazuh", "https://documentation.wazuh.com"),
    ("Splunk", "https://docs.splunk.com"),
    ("Grafana", "https://grafana.com/docs"),
    ("DFIR-IRIS", "https://docs.dfir-iris.org"),
    ("MISP", "https://www.misp-project.org"),
    ("Cowrie", "https://docs.cowrie.org"),
    ("Sigma", "https://sigmahq.io"),
    ("Vagrant · Ansible", "https://developer.hashicorp.com/vagrant · https://docs.ansible.com"),
]


def load_scenarios() -> list[dict]:
    rows = []
    for path in sorted((REPO / "purple" / "scenarios").glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if data["id"] == "benign":
            continue
        rows.append({
            "id": data["id"],
            "name": data["name"],
            "techniques": data.get("techniques", []),
            "sources": {e.get("source") for e in data.get("expected", [])},
        })
    return rows


def context() -> dict:
    scenarios = load_scenarios()
    pairs = [scenarios[i:i + 2] + [None] * (2 - len(scenarios[i:i + 2]))
             for i in range(0, len(scenarios), 2)]
    lots = {lot["n"]: lot for lot in LOTS}
    return {
        "base_css": (HERE / "templates" / "base.css").read_text(encoding="utf-8"),
        "diagrams": {name: fn() for name, fn in diagrams.ALL.items()},
        "lots": LOTS,
        "roles_by_lot": [(lots[n], roles) for n, roles in ROLES.items()],
        "sources": SOURCES,
        "scenarios": scenarios,
        "scenario_pairs": pairs,
        "tools": [
            dict(zip(("name", "version", "role", "icon", "color", "where", "lot"), t, strict=True))
            for t in TOOLS
        ],
        "questions": QUESTIONS,
        "glossary": GLOSSARY,
        "team": TEAM,
        "teacher": TEACHER,
        "year": YEAR,
        "toc": TOC,
        "references": REFERENCES,
        "assets": (HERE / "assets").as_uri(),
    }


def browser() -> str:
    for candidate in BROWSERS:
        if Path(candidate).exists() or shutil.which(candidate):
            return candidate
    raise SystemExit("Edge ou Chrome introuvable : impossible d'imprimer en PDF.")


def render(name: str, ctx: dict) -> Path:
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(HERE / "templates"), autoescape=False)
    env.globals["icon"] = icons.inline
    BUILD.mkdir(exist_ok=True)
    html = BUILD / f"{name}.html"
    html.write_bytes(env.get_template(f"{name}.html.j2").render(**ctx).encode("utf-8"))
    return html


def print_pdf(html: Path, pdf: Path) -> None:
    subprocess.run(
        [
            browser(), "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
            "--virtual-time-budget=5000", f"--print-to-pdf={pdf}", html.as_uri(),
        ],
        check=True, capture_output=True, timeout=240,
    )
    print(f"{pdf.name} : {pdf.stat().st_size // 1024} Ko")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--html", action="store_true", help="HTML seulement")
    args = parser.parse_args(argv)
    ctx = context()
    # Schémas aussi en SVG, pour le README.
    img = REPO / "docs" / "img"
    img.mkdir(exist_ok=True)
    for name, svg in ctx["diagrams"].items():
        (img / f"{name}.svg").write_bytes(svg.encode("utf-8"))
    outputs = {
        "guide": OUT / "Guide-installation-et-demonstration.pdf",
        "dossier": OUT / "Dossier-presentation-projet.pdf",
        "rapport": OUT / "Rapport-projet-SOC-ENICarthage.pdf",
    }
    for name, pdf in outputs.items():
        html = render(name, ctx)
        if not args.html:
            print_pdf(html, pdf)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
