# Grafana — tableaux de bord (lot 5)

## Rôle

Grafana (`grafana`, 192.168.20.40:3000, HTTPS) donne à l'analyste une vue
**temps réel** (rafraîchie toutes les 30 s) des données de Splunk.

## Pourquoi Infinity (cahier § 3.4 : justifier le choix)

| Option | Problème |
|---|---|
| Source de données Splunk officielle | réservée à Grafana **Enterprise / Cloud** (licence payante) |
| Greffon communautaire Splunk | non signé, abandonné depuis 2022 |
| **Infinity** (retenu) | signé par Grafana Labs, appelle n'importe quelle API HTTP : ici l'API REST de Splunk |

Chaque panneau envoie à Splunk `POST /services/search/jobs` avec
`exec_mode=oneshot` (résultats renvoyés en un seul appel, sans tâche à suivre),
la recherche SPL du panneau et la **période affichée dans Grafana**
(`earliest_time`/`latest_time`). Authentification : jeton du compte
`svc_grafana`, rôle Splunk **en lecture seule** ; TLS vérifié avec l'AC du
laboratoire ; seule l'adresse de Splunk est autorisée (`allowedHosts`).

## Tableaux de bord (`dashboards/grafana/`)

Générés par [`build.py`](../../../dashboards/grafana/build.py) (une ligne par
panneau : titre, description, SPL) ; le JSON produit **est** l'export du
livrable L3, et un test vérifie qu'il est à jour.

| Tableau | Panneaux |
|---|---|
| SOC - Vue d'ensemble | détections, sources attaquantes, détections graves, alertes déclenchées, détections par outil, sévérités, top 10 des sources, chaînes d'attaque (risque) |
| SOC - NIDS | alertes Suricata par sévérité, top signatures, services (Zeek), notices Zeek, domaines DNS, User-Agents HTTP |
| SOC - HIDS | alertes Wazuh par sévérité, par machine, top règles + ATT&CK, fichiers modifiés (FIM), échecs SSH, conformité CIS |
| SOC - Réponse | MTTD, MTTR, confinements, cas IRIS, actions par mode, journal de réponse |
| SOC - Couverture ATT&CK | réussies, manquées, statuts, couverture par technique |
| SOC - Déception et CTI | interactions avec le leurre, identifiants essayés, commandes, indicateurs MISP |

Socle : **20 panneaux** (cahier : ≥ 12). Variables `$src`, `$severity`,
`$agent` et période de temps sur les tableaux du socle.

## Export et captures (L3)

- Export : les fichiers `dashboards/grafana/*.json` du dépôt.
- Captures : ouvrir chaque tableau après `lab attack all`, période « dernière
  heure », menu *Partager → Exporter en image* ou capture d'écran.

## À vérifier sur le PC de test

Clés de provisionnement d'Infinity 4.1.8 (`auth_method: bearerToken`,
`tlsAuthWithCACert`, `body_form`) et forme des colonnes `_time` renvoyées par
Splunk. Repli prévu par la conception si Infinity bloque : petit point d'accès
JSON en lecture seule dans soc-responder.
