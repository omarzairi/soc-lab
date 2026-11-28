# Déroulé de la soutenance (L5, 15 minutes)

Préparation la veille : `lab up --profile full`, `lab verify`, `lab snapshot demo`.
Le jour J : `lab restore demo`, ouvrir Splunk, Grafana (*Vue d'ensemble*) et IRIS.

| Min | Qui | Action | Ce qu'on montre |
|---|---|---|---|
| 0-2 | A | `config/lab.yml`, schéma du README | une seule source de vérité ; 3 réseaux ; isolement |
| 2-3 | A | `lab isolate` puis `lab verify isolation` | preuve JSON : NAT coupé, Internet injoignable |
| 3-5 | D | `lab attack S1 S2 --containment enabled` | scan puis brute force en direct |
| 5-7 | B | Grafana *NIDS* ; Splunk : SID 1000001, notice Zeek | signature (Suricata) contre métadonnées (Zeek) |
| 7-9 | C | Splunk : Wazuh 100100, corrélation SOC-COR-01 | même source vue par le réseau ET l'hôte |
| 9-11 | D | IRIS : cas créé ; Kali bloqué (`ping` impossible) ; Grafana *Réponse* | MTTD / MTTR mesurés |
| 11-13 | A | `reports/register.md`, couche ATT&CK Navigator | registre L4 généré, couverture |
| 13-15 | tous | questions | chaque fiche `docs/fr/composants/` |

**Vidéo de secours** (≤ 5 min) : enregistrer la même séquence sur le PC de test.
Après la démonstration : `lab connect` puis `lab restore demo`.
