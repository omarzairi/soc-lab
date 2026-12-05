# SOC de laboratoire automatisé

**Projet de cybersécurité — ENICarthage, 3ᵉ année ingénieur informatique (édition 4 membres)**

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)

Un centre d'opérations de sécurité (SOC) complet, construit **en une commande**
dans des machines virtuelles : il détecte les attaques sur le réseau (Suricata,
Zeek) et sur les serveurs (Wazuh), centralise tout dans Splunk, l'affiche dans
Grafana, **répond automatiquement** aux intrusions et **mesure lui-même** ce qu'il
a détecté en rejouant des attaques réelles depuis Kali Linux.

---

## Sommaire

1. [En bref](#en-bref)
2. [Architecture](#architecture)
3. [Le parcours d'une attaque](#le-parcours-dune-attaque)
4. [Démarrage rapide](#démarrage-rapide)
5. [Commandes](#commandes)
6. [Sécurité : aucune attaque ne sort du laboratoire](#sécurité--aucune-attaque-ne-sort-du-laboratoire)
7. [Couverture du cahier des charges](#couverture-du-cahier-des-charges)
8. [Composants et versions](#composants-et-versions)
9. [Organisation du dépôt](#organisation-du-dépôt)
10. [Équipe](#équipe)
11. [Qualité](#qualité)

---

## En bref

| | |
|---|---|
| **Socle (cahier, lots 1 à 6)** | 7 VMs, 3 réseaux, détection réseau + hôte, SIEM, tableaux de bord, 5 scénarios d'attaque mesurés |
| **Lot 7 — Réponse automatisée** | une alerte Splunk ouvre un cas dans DFIR-IRIS et bloque l'attaquant via Wazuh, avec garde-fous |
| **Lot 8 — Validation continue** | les attaques sont du code : délais de détection mesurés, couche ATT&CK Navigator, tests en CI |
| **Lot 9 — Déception et renseignement** | leurre SSH Cowrie, jetons pièges, MISP qui alimente Suricata, Zeek et Splunk |
| **Automatisation** | Vagrant + Ansible : `lab up` puis `lab provision` construisent tout, `lab attack all` produit le registre des tests |
| **Portabilité** | seul prérequis : un hyperviseur et Vagrant ; images et paquets épinglés et vérifiés |

Documents de référence : [cahier des charges](Cahier_des_charges_Projet_SOC_3INFO.pdf) ·
[contrats entre composants](docs/fr/contrats.md) ·
[matrice des flux](docs/fr/flux.md)

---

## Architecture

```text
 ┌─ Réseau surveillé 192.168.10.0/24 ─── isolé : sans passerelle, sans accès à l'hôte ─┐
 │                                                                                     │
 │   kali .10 (attaquant) ─── scénarios S1-S5 ───> target .20  Apache + DVWA, SSH      │
 │                     └───── lot 9 ─────────────> decoy .30   leurre Cowrie           │
 │                                                                                     │
 └─────────────────────────────────┬───────────────────────────────────────────────────┘
                                   │ copie de tout le trafic (carte en promiscuité)
                                   v
 ┌─ Réseau de gestion SOC 192.168.20.0/24 ─────────────────────────────────────────────┐
 │                                                                                     │
 │   sensor .11   Suricata + Zeek ───┐                                                 │
 │                                   ├── UF 9997 (TLS) ──> splunk .30   SIEM           │
 │   wazuh .10    manager HIDS ──────┘                      │      ^                   │
 │        ^                                                 │      │ API 8089          │
 │        │ agents 1514 (target, decoy)        webhook 8443 │   grafana .40            │
 │        │                                                 v                          │
 │        └──── blocage (API 55000) ──── soar .50   DFIR-IRIS + soc-responder          │
 │                                                                                     │
 │   misp .60 ── indicateurs ──> règles Suricata, renseignement Zeek, lookup Splunk    │
 │                                                                                     │
 └─────────────────────────────────────────────────────────────────────────────────────┘
   Analyste = hôte .1 : Splunk :8000 · Grafana :3000 · IRIS :443 · MISP :443

 Réseau d'administration 192.168.99.0/24 : controller .5 (Ansible, heure, autorité de
 certification, lanceur purple) pilote chaque VM en SSH, même NAT coupé.
```

| VM | Rôle | Surveillé | Gestion SOC | Admin | Lot |
|---|---|---|---|---|---|
| `kali` | attaquant | .10 | — | .210 | socle |
| `target` | serveur cible : Apache + DVWA, SSH, agent Wazuh, auditd | .20 | .20 | .120 | socle |
| `sensor` | sonde : Suricata + Zeek + forwarder Splunk | écoute | .11 | .111 | socle |
| `wazuh` | manager Wazuh + forwarder Splunk | — | .10 | .110 | socle |
| `splunk` | Splunk Enterprise (indexeur + recherche) | — | .30 | .130 | socle |
| `grafana` | Grafana OSS | — | .40 | .140 | socle |
| `controller` | Ansible, serveur de temps, autorité de certification, lanceur purple | — | .5 | .5 | socle |
| `decoy` | leurre Cowrie | .30 | .21 | .121 | 9 |
| `soar` | DFIR-IRIS + soc-responder | — | .50 | .150 | 7 |
| `misp` | MISP | — | .60 | .160 | 9 |

- Le **plan d'adressage du cahier est conservé à l'identique**. Le réseau `admin`
  est un ajout justifié : piloter les VMs **après la coupure du NAT**, sans
  placer Kali sur le réseau du SOC.
- **Une seule source de vérité** : [`config/lab.yml`](config/lab.yml). Les VMs,
  l'inventaire Ansible, `/etc/hosts`, le pare-feu de chaque machine et la
  matrice des flux du rapport en sont tous générés.
- **Chaque machine refuse tout en entrée** sauf les flux de la matrice (nftables).
- **TLS partout**, signé par une autorité de certification propre au laboratoire.

---

## Le parcours d'une attaque

Exemple : le scénario S2 (brute force SSH avec Hydra), lancé par `lab attack S2`.

| Étape | Ce qui se passe | Composant |
|---|---|---|
| 0. Sécurité | le lanceur vérifie que le labo est isolé et qu'un instantané existe | controller |
| 1. Attaque | Hydra essaie une liste de mots de passe sur le SSH de la cible | kali |
| 2. Détection réseau | rafale de connexions SSH : règle Suricata 1000007, notice Zeek | sensor |
| 3. Détection hôte | échecs répétés dans `auth.log` : règle Wazuh 100100 | target → wazuh |
| 4. Centralisation | les trois sources arrivent dans Splunk avec des champs communs (`src`, `dest`…) | splunk |
| 5. Corrélation | même source vue par le réseau **et** par l'hôte : alerte `SOC-COR-01` | splunk |
| 6. Réponse | soc-responder ouvre un cas IRIS et bloque l'IP de Kali sur la cible (durée limitée) | soar |
| 7. Mesure | délai attaque → détection et détection → blocage, écrits au registre (L4) | controller |
| 8. Visualisation | tableaux de bord SOC, NIDS, HIDS, Réponse, Couverture ATT&CK | grafana |

---

## Démarrage rapide

**Prérequis** : VMware Workstation 17 (ou VirtualBox 7) et Vagrant, rien d'autre.
Ansible, Python et tous les outils tournent dans les VMs.
Installation détaillée : [`docs/fr/installation-hote.md`](docs/fr/installation-hote.md).

```powershell
.\lab.cmd init                    # vérifie l'hôte, crée la clé SSH du laboratoire
.\lab.cmd store fetch             # télécharge les images et paquets épinglés (~10 Go, une seule fois)
.\lab.cmd up --profile full       # crée les machines virtuelles
.\lab.cmd provision               # installe et configure tout le laboratoire (Ansible)
.\lab.cmd verify                  # vérifie automatiquement tout le laboratoire
.\lab.cmd attack all              # isole, prend un instantané, attaque, mesure, rapporte
.\lab.cmd creds                   # adresses et identifiants des interfaces web
```

Sous Linux, remplacer `.\lab.cmd` par `./lab.sh`.

| Profil | Hôte conseillé | Contenu |
|---|---|---|
| `lite` | 16 Go | le socle complet (7 VMs, ~10 Go de RAM), Docker Desktop arrêté |
| `standard` | 32 Go | le socle + une extension à la fois |
| `full` | 48 Go et plus | tout le laboratoire |

Les extensions s'activent dans `config/lab.yml` : `lots: { response, deception, cti }`.
Le magasin d'images peut être copié sur une clé USB (`lab store export`) pour
installer le laboratoire sur un autre PC sans tout retélécharger.

---

## Commandes

| Commande | Effet |
|---|---|
| `lab init` | contrôle des prérequis, clé SSH, état local `.lab/` (hors Git) |
| `lab store fetch \| verify \| export \| import` | magasin d'images et de paquets épinglés, vérifiés par somme de contrôle |
| `lab up [--profile p] [--only vm1,vm2]` | création ou démarrage des VMs (relançable sans risque) |
| `lab provision [--tags lot]` | relance la configuration de tout ou partie du laboratoire |
| `lab verify [isolation \| lot]` | vérifications automatiques ; `isolation` écrit une preuve JSON |
| `lab isolate` / `lab connect` | coupe / rétablit l'accès Internet (NAT) de toutes les VMs |
| `lab attack <scénario… \| all>` | sécurité → instantané → scénarios → mesures → registre des tests |
| `lab report` | régénère le registre des tests (L4) et la couche ATT&CK |
| `lab snapshot <nom>` / `lab restore <nom>` | instantanés de toutes les VMs |
| `lab creds` / `lab trust` | identifiants des interfaces ; faire confiance à l'AC du labo dans le navigateur |
| `lab untrust` | retirer cette AC du magasin de l'utilisateur (fin du projet, PC prêté) : sa clé privée reste dans `.lab\secrets` |
| `lab status` / `lab halt` / `lab destroy` | état, arrêt, suppression |

---

## Sécurité : aucune attaque ne sort du laboratoire

Exigence du cahier (§ 4.7), **vérifiée par le code** à chaque campagne :

1. le réseau surveillé n'a **ni passerelle ni adaptateur sur l'hôte** ;
2. `lab isolate` désactive la carte NAT de **chaque** VM et limite la sortie de
   Kali au seul réseau surveillé ;
3. `lab attack` **refuse de démarrer** sans preuve d'isolement récente : NAT coupé
   partout, aucune route par défaut, Internet et DNS injoignables depuis Kali.
   **Une VM qui ne répond pas fait échouer la vérification** (jamais de « isolé »
   par défaut) ;
4. un **instantané** de toutes les VMs est pris avant chaque campagne ;
5. la preuve d'isolement est jointe au registre des tests.

Le compte faible et les fichiers pièges de la cible sont **volontaires**,
documentés, et n'existent que dans ce laboratoire isolé.

---

## Couverture du cahier des charges

| Lot | Réalisation | Documentation |
|---|---|---|
| 1 — Infrastructure | VMs depuis `lab.yml`, 3 réseaux, heure commune (chrony), pare-feu par flux, copie du trafic vérifiée par tcpdump | [architecture](docs/fr/architecture.md) · [plateforme](docs/fr/composants/plateforme.md) |
| 2 — NIDS | Suricata 8.0 (ET Open + 9 règles maison), Zeek 8.0 (JSON + scripts de détection) | [Suricata](docs/fr/composants/suricata.md) · [Zeek](docs/fr/composants/zeek.md) |
| 3 — HIDS | Wazuh 4.14 : FIM, SCA, auditd, 14 règles locales rejouées en CI par `wazuh-logtest` | [Wazuh](docs/fr/composants/wazuh.md) · [auditd](docs/fr/composants/auditd.md) |
| 4 — SIEM | Splunk 10.6, index dédiés, application de normalisation, 13+ recherches, alertes, corrélation multi-sources, score de risque | [Splunk](docs/fr/composants/splunk.md) · [recherches](docs/fr/composants/recherches-spl.md) |
| 5 — Visualisation | Grafana 13 + Infinity → API Splunk, 6 tableaux de bord versionnés | [Grafana](docs/fr/composants/grafana.md) |
| 6 — Scénarios | S1 à S5 + scénarios avancés, exécutés et mesurés automatiquement | [scénarios](docs/fr/scenarios.md) |
| 7 — Réponse | DFIR-IRIS + soc-responder (enrichissement, cas, confinement, audit) | [soc-responder](docs/fr/composants/soc-responder.md) |
| 8 — Validation continue | lanceur purple, Atomic Red Team, règles Sigma, CI | [purple](docs/fr/composants/purple.md) |
| 9 — Déception et CTI | Cowrie, jetons pièges, MISP et ses exports | [Cowrie](docs/fr/composants/cowrie.md) · [MISP](docs/fr/composants/misp.md) |

| Livrable | Où |
|---|---|
| L1 rapport | rédigé par l'équipe à partir de `docs/fr/` et des rapports générés |
| L2 dossier de configuration | ce dépôt : chaque fichier de configuration est commenté en français |
| L3 tableaux de bord et alertes | `dashboards/grafana/*.json` et l'application Splunk `detections/splunk/apps/soc_lab` |
| L4 registre des tests | `reports/register.md` / `.csv`, généré par `lab attack` |
| L5 soutenance | déroulé de démonstration : [`docs/fr/demo.md`](docs/fr/demo.md) |

---

## Composants et versions

Toutes les versions sont **épinglées** ([`config/versions.yml`](config/versions.yml),
[`config/artifacts.tsv`](config/artifacts.tsv)) : une mise à jour silencieuse ne
peut pas casser la démonstration.

| Composant | Version | Pourquoi ce choix |
|---|---|---|
| Ubuntu (toutes les VMs sauf Kali) | 24.04 LTS (Bento 202510.26.0) | support long, paquets de tous les composants |
| Kali Linux | rolling 2026.2 | outils offensifs officiels |
| Suricata | 8.0.x (PPA OISF 8.0) | branche stable figée |
| Zeek | 8.0.x (paquet `zeek-8.0`) | LTS mature ; `zeek-lts` est passé en 9.0 |
| Wazuh | 4.14.11 | la 5.0 supprime l'API de réponse active utilisée au lot 7 |
| Splunk Enterprise / UF | 10.6.2.5 | magasin local (téléchargé une fois, vérifié en SHA-512) |
| Grafana / Infinity | 13.3.2 / 4.1.8 | Infinity est signé par Grafana Labs ; la source Splunk officielle exige Grafana Enterprise |
| DFIR-IRIS | v2.4.29 | la v3 (bêta) change l'API |
| Cowrie | 3.1.8 | leurre SSH/Telnet de référence |
| ansible-core | 2.21.x | dernière branche compatible avec le Python d'Ubuntu 24.04 |

---

## Organisation du dépôt

| Dossier | Contenu |
|---|---|
| `config/` | source unique de vérité : topologie, images et paquets épinglés, versions |
| `ansible/` | inventaire dynamique, un rôle par composant, un playbook par lot, vérifications |
| `detections/` | détection *as code* : règles Suricata, scripts Zeek, règles Wazuh, applications Splunk, Sigma, tests rejoués |
| `dashboards/grafana/` | tableaux de bord provisionnés (export L3) |
| `purple/` | lanceur de scénarios, scénarios, tests Atomic Red Team |
| `services/soc-responder/` | service de réponse automatisée (lot 7) |
| `scripts/` | CLI de l'hôte, amorçage du contrôleur, contrôles qualité, générateurs |
| `tools/labconfig/` | bibliothèque Python qui lit `lab.yml` (inventaire, pare-feu, matrice des flux) |
| `docs/fr/` | documentation technique : architecture, contrats, une fiche par composant |

---

## Équipe

| Membre | Socle | Extension | Thème |
|---|---|---|---|
| A — Plateforme | lot 1 : automatisation, ICP, isolement, heure | lot 8 | « le labo est reproductible et mesurable » |
| B — Réseau | lot 2 : Suricata, Zeek | lot 9 renseignement | « le réseau est surveillé et nourri de renseignement » |
| C — Hôte et SIEM | lots 3 et 4 : Wazuh, Splunk, corrélation | lot 9 déception | « chaque signal est centralisé et corrélé » |
| D — Visualisation et réponse | lots 5 et 6 : Grafana, scénarios | lot 7 | « l'analyste voit, décide et agit » |

Chaque membre doit pouvoir expliquer l'ensemble : chaque fichier est commenté
et chaque composant a sa fiche dans [`docs/fr/composants/`](docs/fr/composants/).

---

## Qualité

- **Rien n'est fait à la main** : toute la configuration est dans Ansible et
  relançable sans effet de bord (deuxième exécution = aucun changement).
- **Aucun secret dans Git** : mots de passe générés aléatoirement dans `.lab/`.
- **Tests automatiques** à chaque envoi (GitHub Actions) : `yamllint`,
  `ansible-lint` (profil *production*), `ruff`, `shellcheck`, tests `pytest`,
  analyse des scripts PowerShell, et **rejeu des détections** : règles Suricata
  et scripts Zeek sur des captures réseau, règles Wazuh dans `wazuh-logtest`.
- Historique lisible : commits conventionnels, une modification par commit.

Le laboratoire est développé sur un PC de 16 Go et **validé sur le PC de test**
de l'équipe (profil `full`) avec la procédure de recette
[`docs/fr/recette.md`](docs/fr/recette.md).
