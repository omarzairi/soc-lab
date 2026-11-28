#!/usr/bin/env python3
"""Génère les tableaux de bord Grafana du SOC (dashboards/grafana/*.json).

Pourquoi un générateur : chaque panneau interroge Splunk par la source de
données Infinity avec la même mécanique (POST /services/search/jobs en mode
« oneshot », fenêtre de temps de Grafana, filtres $src/$severity/$agent).
L'écrire une fois ici évite 30 copies d'un bloc JSON et rend chaque panneau
lisible : un titre, une description, une recherche SPL, un type de visuel.
Les fichiers JSON produits sont versionnés (export du livrable L3) et un
test vérifie qu'ils sont à jour.

Utilisation : python dashboards/grafana/build.py
"""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATASOURCE = {"type": "yesoreyeram-infinity-datasource", "uid": "splunk-infinity"}
# Filtre commun des panneaux de détection (variables du tableau de bord).
FILTER = 'src="$src" severity="$severity" agent="$agent"'
DETECTIONS = (
    "((index=nids_suricata event_type=alert) OR (index=nids_zeek sourcetype=zeek:notice)"
    " OR index=hids_wazuh OR index=deception)"
)


def target(spl: str, columns: list[tuple[str, str, str]]) -> dict:
    """Requête Infinity : recherche Splunk « oneshot » sur la période affichée."""
    return {
        "refId": "A",
        "datasource": DATASOURCE,
        "type": "json",
        "source": "url",
        "parser": "backend",
        "format": "table",
        "url": "/services/search/jobs",
        "url_options": {
            "method": "POST",
            "body_type": "x-www-form-urlencoded",
            "body_form": [
                {"key": "search", "value": spl if spl.startswith("|") else "search " + spl},
                {"key": "exec_mode", "value": "oneshot"},
                {"key": "output_mode", "value": "json"},
                {"key": "count", "value": "0"},
                {"key": "earliest_time", "value": "${__from:date:seconds}"},
                {"key": "latest_time", "value": "${__to:date:seconds}"},
            ],
        },
        "root_selector": "results",
        "columns": [{"selector": s, "text": t, "type": k} for s, t, k in columns],
    }


def panel(kind: str, title: str, description: str, spl: str, columns, w=12, h=8) -> dict:
    return {
        "type": kind,
        "title": title,
        "description": description,
        "datasource": DATASOURCE,
        "targets": [target(spl, columns)],
        "fieldConfig": {"defaults": {}, "overrides": []},
        "options": {},
        "gridPos": {"w": w, "h": h},
    }


def stat(title, description, spl, field="count"):
    return panel("stat", title, description, spl, [(field, title, "number")], w=6, h=4)


def series(title, description, spl, by_columns):
    cols = [("_time", "Temps", "timestamp")] + [(c, c, "number") for c in by_columns]
    return panel("timeseries", title, description, spl, cols)


def table(title, description, spl, columns, w=12):
    return panel("table", title, description, spl, columns, w=w)


def pie(title, description, spl, label, value="count"):
    return panel(
        "piechart", title, description, spl, [(label, label, "string"), (value, "Nombre", "number")]
    )


def bar(title, description, spl, label, value="count"):
    return panel(
        "barchart", title, description, spl, [(label, label, "string"), (value, "Nombre", "number")]
    )


def layout(panels: list[dict]) -> list[dict]:
    """Place les panneaux de gauche à droite sur une grille de 24 colonnes."""
    x = y = row_h = 0
    for number, p in enumerate(panels, start=1):
        w, h = p["gridPos"]["w"], p["gridPos"]["h"]
        if x + w > 24:
            x, y, row_h = 0, y + row_h, 0
        p["id"] = number
        p["gridPos"] = {"x": x, "y": y, "w": w, "h": h}
        x, row_h = x + w, max(row_h, h)
    return panels


def variables(with_filters: bool) -> dict:
    if not with_filters:
        return {"list": []}
    text = [("src", "Adresse source"), ("agent", "Machine (agent)")]
    items = [
        {
            "type": "textbox",
            "name": name,
            "label": label,
            "query": "*",
            "current": {"text": "*", "value": "*"},
            "hide": 0,
        }
        for name, label in text
    ]
    levels = ["*", "low", "medium", "high", "critical"]
    items.insert(
        1,
        {
            "type": "custom",
            "name": "severity",
            "label": "Sévérité",
            "query": ",".join(levels),
            "current": {"text": "*", "value": "*"},
            "hide": 0,
            "options": [{"text": v, "value": v, "selected": v == "*"} for v in levels],
        },
    )
    return {"list": items}


def dashboard(uid: str, title: str, description: str, panels: list[dict], filters=True) -> dict:
    return {
        "uid": uid,
        "title": title,
        "description": description,
        "tags": ["soc-lab"],
        "timezone": "utc",
        "refresh": "30s",
        "time": {"from": "now-1h", "to": "now"},
        "schemaVersion": 39,
        "editable": True,
        "templating": variables(filters),
        "panels": layout(panels),
    }


def build() -> dict[str, dict]:
    det = f"{DETECTIONS} {FILTER}"
    overview = dashboard(
        "soc-overview",
        "SOC - Vue d'ensemble",
        "Vue de synthèse de l'analyste : volume et gravité des détections, attaquants, chaînes d'attaque.",
        [
            stat(
                "Détections",
                "Nombre total de détections (réseau, hôte, leurre) sur la période.",
                f"{det} | stats count",
            ),
            stat(
                "Sources attaquantes",
                "Adresses distinctes à l'origine d'au moins une détection.",
                f"{det} | stats dc(src) as count",
            ),
            stat(
                "Détections graves",
                "Détections de sévérité haute ou critique : à traiter en priorité.",
                f'{det} severity IN ("high", "critical") | stats count',
            ),
            stat(
                "Alertes déclenchées",
                "Alertes Splunk du SOC réellement déclenchées (journal d'audit).",
                'index=_audit action=alert_fired ss_name="SOC-*" | stats count',
            ),
            series(
                "Détections par outil",
                "Évolution des détections par outil : un pic simultané réseau + hôte signale une attaque en cours.",
                f"{det} | timechart span=1m count by vendor_product",
                ["suricata", "zeek", "wazuh", "cowrie"],
            ),
            pie(
                "Répartition par sévérité",
                "Part de chaque niveau de sévérité normalisé.",
                f"{det} | stats count by severity",
                "severity",
            ),
            bar(
                "Top 10 des sources",
                "Adresses les plus actives : l'attaquant ressort immédiatement.",
                f"{det} | top limit=10 src | fields src count",
                "src",
            ),
            # Mêmes comptes que SOC-COR-02 : une détection peut porter plusieurs
            # tactiques séparées par « | » (dc(tactic) compterait la chaîne entière).
            table(
                "Chaînes d'attaque (score de risque)",
                "Sources classées par risque cumulé, techniques distinctes et tactiques ATT&CK (corrélation SOC-COR-02 : au moins 2 de chaque).",
                'index=soc_risk | stats sum(risk_score) as risque values(tactic) as tactic_raw dc(technique_id) as nb_techniques values(technique_id) as techniques by src | eval tactic_list=mvdedup(split(mvjoin(tactic_raw, "|"), "|")), tactiques=mvcount(mvfilter(tactic_list!="unknown")) | sort - risque',
                [
                    ("src", "Source", "string"),
                    ("risque", "Risque", "number"),
                    ("nb_techniques", "Techniques distinctes", "number"),
                    ("tactiques", "Tactiques", "number"),
                    ("techniques", "Techniques", "string"),
                ],
            ),
        ],
    )
    nids = dashboard(
        "soc-nids",
        "SOC - Détection réseau (NIDS)",
        "Suricata (signatures) et Zeek (métadonnées) sur le trafic du réseau surveillé.",
        [
            series(
                "Alertes Suricata par sévérité",
                "Alertes de signature dans le temps, par sévérité.",
                f"index=nids_suricata event_type=alert {FILTER} | timechart span=1m count by severity",
                ["high", "medium", "low"],
            ),
            bar(
                "Top signatures Suricata",
                "Règles qui se déclenchent le plus (règles du laboratoire SID 1000001+ et ET Open).",
                f"index=nids_suricata event_type=alert {FILTER} | top limit=10 signature | fields signature count",
                "signature",
            ),
            pie(
                "Connexions par service (Zeek)",
                "Services contactés d'après conn.log : un service inhabituel saute aux yeux.",
                'index=nids_zeek sourcetype=zeek:conn src="$src" | stats count by service',
                "service",
            ),
            table(
                "Notices Zeek",
                "Détections comportementales de Zeek (scan, brute force, injection SQL, outils).",
                'index=nids_zeek sourcetype=zeek:notice src="$src" | stats count latest(_time) as derniere by note src dest | sort - count',
                [
                    ("note", "Notice", "string"),
                    ("src", "Source", "string"),
                    ("dest", "Destination", "string"),
                    ("count", "Nombre", "number"),
                ],
            ),
            table(
                "Domaines DNS demandés",
                "Domaines les plus résolus (dns.log) : repérer un domaine de commande et contrôle.",
                'index=nids_zeek sourcetype=zeek:dns src="$src" | top limit=15 query | fields query count',
                [("query", "Domaine", "string"), ("count", "Nombre", "number")],
            ),
            table(
                "User-Agents HTTP",
                "Clients HTTP vus par Zeek : sqlmap, Nikto ou Hydra s'y annoncent souvent.",
                'index=nids_zeek sourcetype=zeek:http src="$src" | stats count dc(dest) as serveurs by user_agent | sort - count',
                [
                    ("user_agent", "User-Agent", "string"),
                    ("count", "Nombre", "number"),
                    ("serveurs", "Serveurs", "number"),
                ],
            ),
        ],
    )
    hids = dashboard(
        "soc-hids",
        "SOC - Détection hôte (HIDS)",
        "Alertes Wazuh des machines surveillées : intégrité, authentification, audit, conformité.",
        [
            series(
                "Alertes Wazuh par sévérité",
                "Alertes de l'hôte dans le temps, par sévérité normalisée.",
                f"index=hids_wazuh {FILTER} | timechart span=1m count by severity",
                ["critical", "high", "medium", "low"],
            ),
            bar(
                "Alertes par machine",
                "Machines surveillées les plus touchées.",
                f"index=hids_wazuh {FILTER} | top limit=10 agent | fields agent count",
                "agent",
            ),
            table(
                "Top règles Wazuh",
                "Règles qui se déclenchent le plus, avec leur technique ATT&CK.",
                f"index=hids_wazuh {FILTER} | stats count values(mitre_technique_id) as attack by rule_id signature | sort - count",
                [
                    ("rule_id", "Règle", "string"),
                    ("signature", "Description", "string"),
                    ("attack", "ATT&CK", "string"),
                    ("count", "Nombre", "number"),
                ],
            ),
            table(
                "Fichiers modifiés (FIM)",
                "Fichiers sensibles ajoutés, modifiés ou supprimés (intégrité temps réel).",
                'index=hids_wazuh "rule.groups{}"=syscheck agent="$agent" | stats count latest(_time) as derniere by agent syscheck.path syscheck.event | sort - derniere',
                [
                    ("agent", "Machine", "string"),
                    ("syscheck.path", "Fichier", "string"),
                    ("syscheck.event", "Événement", "string"),
                    ("count", "Nombre", "number"),
                ],
            ),
            series(
                "Échecs d'authentification SSH",
                "Échecs de connexion dans le temps : un mur vertical = brute force.",
                'index=hids_wazuh "rule.groups{}"=authentication_failed src="$src" | timechart span=1m count',
                ["count"],
            ),
            table(
                "Conformité CIS (SCA)",
                "Score de conformité CIS Ubuntu 24.04 de chaque machine.",
                'index=hids_wazuh "rule.groups{}"=sca "data.sca.type"=summary | stats latest(data.sca.score) as score latest(data.sca.failed) as echecs by agent',
                [
                    ("agent", "Machine", "string"),
                    ("score", "Score (%)", "number"),
                    ("echecs", "Contrôles en échec", "number"),
                ],
            ),
        ],
    )
    response = dashboard(
        "soc-response",
        "SOC - Réponse (MTTD / MTTR)",
        "Lot 7 : délai de détection (MTTD) mesuré par les scénarios, délai de réponse (MTTR) de soc-responder.",
        [
            stat(
                "MTTD moyen (s)",
                "Délai moyen entre le début d'une attaque et sa première détection (scénarios purple).",
                "index=purple status=detected | stats avg(detection_delay_s) as count | eval count=round(count, 1)",
            ),
            stat(
                "MTTR moyen (s)",
                "Délai moyen entre l'alerte et le confinement confirmé (soc-responder).",
                "index=soar event_type=contained | stats avg(mttr_s) as count | eval count=round(count, 1)",
            ),
            stat(
                "Confinements",
                "Blocages d'attaquants posés (ou simulés en dry-run) par soc-responder.",
                "index=soar event_type=contained | stats count",
            ),
            stat(
                "Cas ouverts",
                "Cas créés dans DFIR-IRIS par soc-responder.",
                "index=soar event_type=case | stats count",
            ),
            bar(
                "Actions par type et mode",
                "Ce que fait soc-responder, en mode réel (enabled) ou simulé (dry-run).",
                'index=soar | eval action=event_type . " (" . mode . ")" | stats count by action',
                "action",
            ),
            table(
                "Journal de réponse",
                "Dernières actions de soc-responder, avec le playbook et le résultat.",
                "index=soar | table _time event_type playbook search_name src mode result mttr_s | sort - _time",
                [
                    ("_time", "Heure", "timestamp"),
                    ("event_type", "Action", "string"),
                    ("playbook", "Playbook", "string"),
                    ("src", "Source", "string"),
                    ("mode", "Mode", "string"),
                    ("result", "Résultat", "string"),
                ],
                w=24,
            ),
        ],
        filters=False,
    )
    coverage = dashboard(
        "soc-coverage",
        "SOC - Couverture ATT&CK",
        "Lot 8 : résultat de la dernière campagne de scénarios, technique par technique.",
        [
            stat(
                "Détections attendues réussies",
                "Détections attendues effectivement observées lors de la dernière campagne.",
                'index=purple | eventstats latest(run_id) as last_run | where run_id=last_run AND status="detected" | stats count',
            ),
            stat(
                "Détections manquées",
                "Détections attendues non observées : trous de couverture à corriger.",
                'index=purple | eventstats latest(run_id) as last_run | where run_id=last_run AND status="missed" | stats count',
            ),
            pie(
                "Statut des détections",
                "Part des détections réussies, partielles et manquées (dernière campagne).",
                "index=purple | eventstats latest(run_id) as last_run | where run_id=last_run | stats count by status",
                "status",
            ),
            table(
                "Couverture par technique",
                "Chaque technique jouée, l'outil qui devait la voir, le statut et le délai de détection.",
                "index=purple | eventstats latest(run_id) as last_run | where run_id=last_run | table scenario_id technique_id detection source status detection_delay_s ingestion_lag_s",
                [
                    ("scenario_id", "Scénario", "string"),
                    ("technique_id", "Technique", "string"),
                    ("detection", "Détection", "string"),
                    ("source", "Outil", "string"),
                    ("status", "Statut", "string"),
                    ("detection_delay_s", "Délai (s)", "number"),
                    ("ingestion_lag_s", "Latence (s)", "number"),
                ],
                w=24,
            ),
        ],
        filters=False,
    )
    deception = dashboard(
        "soc-deception-cti",
        "SOC - Déception et renseignement",
        "Lot 9 : interactions avec le leurre Cowrie et correspondances avec les indicateurs MISP.",
        [
            series(
                "Interactions avec le leurre",
                "Toute activité sur le leurre est suspecte : aucun utilisateur légitime ne s'y connecte.",
                "index=deception | timechart span=1m count by eventid",
                [
                    "cowrie.session.connect",
                    "cowrie.login.failed",
                    "cowrie.login.success",
                    "cowrie.command.input",
                ],
            ),
            table(
                "Identifiants essayés sur le leurre",
                "Couples identifiant / mot de passe tentés : révèle les listes de l'attaquant.",
                'index=deception eventid IN ("cowrie.login.failed", "cowrie.login.success") | stats count by src username password eventid | sort - count',
                [
                    ("src", "Source", "string"),
                    ("username", "Identifiant", "string"),
                    ("password", "Mot de passe", "string"),
                    ("eventid", "Résultat", "string"),
                    ("count", "Nombre", "number"),
                ],
            ),
            table(
                "Commandes tapées sur le leurre",
                "Ce que fait l'attaquant une fois « connecté » : son objectif apparaît.",
                'index=deception eventid="cowrie.command.input" | table _time src input',
                [
                    ("_time", "Heure", "timestamp"),
                    ("src", "Source", "string"),
                    ("input", "Commande", "string"),
                ],
            ),
            stat(
                "Indicateurs MISP chargés",
                "Nombre d'indicateurs exportés par MISP vers Splunk (lookup misp_ioc).",
                "| inputlookup misp_ioc | stats count",
            ),
            table(
                "Indicateurs MISP observés",
                "Indicateurs connus vus par Zeek (framework Intel alimenté par MISP).",
                "index=nids_zeek sourcetype=zeek:intel | stats count latest(_time) as derniere by seen.indicator seen.indicator_type src",
                [
                    ("seen.indicator", "Indicateur", "string"),
                    ("seen.indicator_type", "Type", "string"),
                    ("src", "Source", "string"),
                    ("count", "Nombre", "number"),
                ],
            ),
        ],
        filters=False,
    )
    return {d["uid"]: d for d in (overview, nids, hids, response, coverage, deception)}


def render(dash: dict) -> str:
    return json.dumps(dash, ensure_ascii=False, indent=2) + "\n"


def main() -> int:
    for uid, dash in build().items():
        (HERE / f"{uid}.json").write_text(render(dash), encoding="utf-8", newline="\n")
        print(f"{uid}.json : {len(dash['panels'])} panneaux")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
