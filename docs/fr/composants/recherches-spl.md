# Recherches, alertes et corrélations SPL (lot 4.4)

Toutes les recherches sont dans
[`detections/splunk/apps/soc_lab/default/savedsearches.conf`](../../../detections/splunk/apps/soc_lab/default/savedsearches.conf),
versionnées et commentées. Elles reposent sur les **champs normalisés** de
`TA-soc-lab` : une même recherche couvre Suricata, Zeek, Wazuh et Cowrie.

## Champs normalisés (cahier 4.3)

| Champ | Suricata | Zeek | Wazuh | Cowrie |
|---|---|---|---|---|
| `src` / `dest` | `src_ip` / `dest_ip` | `id.orig_h` / `id.resp_h` | `data.srcip` / `data.dstip` | `src_ip` / `dst_ip` |
| `signature` | `alert.signature` | `msg` (notice) | `rule.description` | `eventid` |
| `rule_id` | `alert.signature_id` | `note` | `rule.id` | `eventid` |
| `severity` | 1→high, 2→medium, 3→low | medium | niveau ≥12 critical, ≥8 high, ≥5 medium | high si connexion/commande |
| `agent` | hôte | hôte | `agent.name` | hôte |

`src` est toujours l'attaquant : les SID Suricata 1000009 (jeton piège dans
la réponse HTTP) et 1000012 (rafale de 404) reconnaissent la réponse du
serveur, leurs adresses et ports sont donc inversés par `TA-soc-lab`.

## Alertes (au moins 4 exigées : 11 livrées)

Planifiées **chaque minute** sur les 5 dernières minutes ; un résultat par
adresse source (macro `soc_alert_summary` : nombre, première et dernière
occurrence, destinations, signatures) ; une même source n'alerte pas plus
d'une fois toutes les 10 minutes (suppression par `src`).

| Alerte | Logique |
|---|---|
| SOC-ALR-01 Scan de ports | SID 1000001 **ou** notice Zeek `SOCLab::Port_Scan` |
| SOC-ALR-02 Brute force SSH | Wazuh 100100/100113 **ou** SID 1000007 **ou** notices SSH de Zeek |
| SOC-ALR-03 Modification FIM | tout événement d'intégrité (`rule.groups{}=syscheck`) |
| SOC-ALR-04 Suricata sévérité 1 | `alert.severity=1` |
| SOC-ALR-05 Attaque web | SID 1000002-1000006, Wazuh 100104, notices Zeek SQLi/outil |
| SOC-ALR-06 Création de compte | Wazuh 100102 |
| SOC-ALR-07 Web shell | Wazuh 100103 |
| SOC-ALR-08 Jeton piège lu | Wazuh 100105 **ou** SID 1000009 |
| SOC-ALR-09 Interaction leurre | index `deception` ou Wazuh 100120-100122 |
| SOC-ALR-10 IOC MISP | intel Zeek, règle Suricata issue de MISP, ou lookup `misp_ioc` |
| SOC-ALR-11 Inondation SYN | SID 1000008 |

## La corrélation du cahier : SOC-COR-01 Scan puis brute force

```spl
(index=nids_suricata event_type=alert signature_id=1000001)
  OR (index=nids_zeek sourcetype=zeek:notice note="SOCLab::Port_Scan")
  OR (index=hids_wazuh rule_id IN (100100, 5760, 5710, 5712, 5763))
| eval phase=if(index="hids_wazuh", "brute_force", "scan")
| stats dc(phase) as phases count min(_time) as first_time max(_time) as last_time
        values(dest) as dest values(rule_id) as rule_id by src
| where phases=2
```

1. on récupère en **une seule recherche** les scans (réseau) et les échecs
   SSH (hôte) des 10 dernières minutes ;
2. chaque événement reçoit sa *phase* ;
3. `stats … by src` regroupe par attaquant et compte les phases distinctes ;
4. on ne garde que les sources qui ont fait **les deux**.

Pourquoi `stats` et pas `join` : `join` lance une sous-recherche limitée
(50 000 résultats, 60 s) et lit les données deux fois ; `stats` fait un seul
passage, sans limite, et reste lisible.

## Corrélation avancée : score de risque (SOC-RSK-01 → SOC-COR-02)

1. **SOC-RSK-01** (toutes les 5 min) : chaque détection reçoit un poids selon
   sa gravité (critique 40, haute 25, moyenne 10, basse 5) et sa tactique
   ATT&CK (lookup `attack_mapping`), puis est écrite dans l'index `soc_risk`
   (`collect`) ;
2. **SOC-COR-02** : alerte quand une source cumule **≥ 100 points sur au moins
   2 techniques distinctes couvrant au moins 2 tactiques, en 30 minutes**.
   Une technique peut relever de plusieurs tactiques (T1078, règle 100101, en
   a quatre) : sans le compte des techniques, une seule détection répétée
   passerait pour une chaîne d'attaque.

Intérêt : une détection isolée (un scan) ne réveille pas l'analyste ; une
**chaîne** (reconnaissance + accès + persistance) le fait, même si chaque
étape seule est de faible gravité. C'est le principe du *risk-based alerting*.

## Rapports (SOC-RPT-01 à 10)

Top des sources, alertes Suricata par signature, alertes Wazuh par règle et
machine, services contactés (Zeek), domaines DNS, User-Agents HTTP, échecs SSH
par compte, chronologie d'une source, conformité SCA, couverture ATT&CK
observée. Avec les alertes et corrélations : **24 recherches** (cahier : ≥ 10).

## Faux positifs et réglages

- Le scénario `benign` du lanceur purple (navigation, connexions
  d'administration légitimes) est joué avant les attaques : toute alerte qu'il
  déclenche est comptée comme faux positif dans le registre (cahier 6.2).
- Seuils repris de l'éditeur (brute force : 8 échecs / 2 min), exclusions
  explicites (logrotate, outils d'authentification lisant `/etc/shadow`).
