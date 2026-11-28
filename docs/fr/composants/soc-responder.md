# soc-responder et DFIR-IRIS — réponse automatisée (lot 7)

## Ce que ça fait

Une alerte Splunk (action `soc_responder` de l'application `soc_lab`) arrive
en HTTPS sur `https://soar.socmgmt:8443/hooks` (jeton dans l'en-tête
`Authorization`). Le service choisit le
**playbook** associé au nom de l'alerte et exécute ses étapes :

| Étape | Effet |
|---|---|
| `enrich` | événements de la même source dans tous les index (Splunk, 15-60 min) |
| `case` | alerte DFIR-IRIS avec l'IOC de l'attaquant, escaladée en cas si demandé |
| `contain` | blocage de l'attaquant par la réponse active Wazuh (`lab-block`), durée limitée |
| `share` | signalement à MISP (lot 9), sinon audité « skipped » |

| Alerte | Playbook | Confinement |
|---|---|---|
| SOC-ALR-02 Brute force SSH | `ssh_bruteforce` | oui |
| SOC-COR-01 Scan puis brute force | `scan_then_bruteforce` (cas escaladé) | oui |
| SOC-ALR-09 Interaction leurre | `honeypot` (+ partage MISP) | non |
| SOC-ALR-10 IOC MISP | `misp_ioc` | non |
| SOC-ALR-07 Web shell | `web_shell` | **non : un humain décide** |

Chaque action est **auditée** dans Splunk (index `soar`, `soar:audit`) : le
tableau de bord *Réponse* en tire le **MTTR** (alerte → confinement) ; le
**MTTD** vient des mesures du lanceur purple.

## Garde-fous

- jeton secret dans le chemin, comparé en temps constant, **et** adresse
  source autorisée (Splunk seul) ;
- jamais de blocage d'une adresse de `socmgmt`, `admin` ou de la liste
  blanche (vérifié ici **et** dans le script `lab-block` de l'agent) ;
- mode `dry-run` par défaut (`settings.response_containment` de `lab.yml`) :
  la décision est journalisée sans bloquer ; `enabled` pour la démonstration ;
- blocage limité à `response_block_ttl_s` (300 s), expiration native nftables ;
- une seule réponse par (alerte, source) en 10 minutes ;
- API d'administration (`/api/v1/mode`, `/api/v1/release`) protégée par jeton :
  le lanceur purple règle le mode par scénario et lève les blocages après.

## Pourquoi un service maison plutôt que Shuffle ou n8n

Shuffle exige OpenSearch (≥ 4 Go de RAM) ; la licence de n8n n'est pas libre.
soc-responder fait quelques centaines de lignes testées (`pytest`, 11 tests)
que chaque membre peut expliquer, et DFIR-IRIS (LGPL) apporte la gestion de
cas standard du métier. Le client IRIS est isolé dans une classe : la v3 de
l'API (en bêta) ne demanderait que cette adaptation.

## Moment de démonstration

`lab attack S1 S2 --containment enabled` : Hydra démarre ; quelques dizaines
de secondes plus tard, Kali est coupé de la cible, un cas IRIS existe avec le
scan, les échecs et les tags ATT&CK, et le tableau *Réponse* affiche le MTTR.

## À vérifier sur le PC de test

Identifiants de type d'IOC et de statut d'alerte d'IRIS 2.4.29
(`ioc_type_id`, `alert_status_id`), commandes des conteneurs IRIS, champ
`arguments` de `PUT /active-response` transmis au script.
