<div align="center">

# Laboratoire SOC automatisé

**Attaquer · Détecter · Répondre · Mesurer**, dans un laboratoire isolé que l'on reconstruit en entier sur n'importe quel PC.

[![CI](https://github.com/omarzairi/soc-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/omarzairi/soc-lab/actions/workflows/ci.yml)
![Vagrant](https://img.shields.io/badge/Vagrant-2.4-1868F2?logo=vagrant&logoColor=white)
![Ansible](https://img.shields.io/badge/Ansible-core%202.21-EE0000?logo=ansible&logoColor=white)
![Splunk](https://img.shields.io/badge/Splunk-10.6-65A637?logo=splunk&logoColor=white)
![Grafana](https://img.shields.io/badge/Grafana-13-F46800?logo=grafana&logoColor=white)
![Wazuh](https://img.shields.io/badge/Wazuh-4.14-3b82f6)
![Suricata](https://img.shields.io/badge/Suricata-8.0-06b6d4)
![Zeek](https://img.shields.io/badge/Zeek-8.0-14b8a6)

Projet du module Cybersécurité · ENICarthage · 3ᵉ année Génie Informatique · 2026–2027<br>
**Nour Bribech · Arij Chabouh · Omar Zairi · Emna Thouabtia**

</div>

![Les quatre missions du laboratoire](docs/img/pillars.svg)

## Démo

Une campagne d'attaques jouée sur le poste de test : les quatre capteurs (Suricata, Zeek, Wazuh, Cowrie) alimentent Splunk, les corrélations et le score de risque remontent dans Grafana, et les incidents arrivent dans DFIR-IRIS.

![Grafana : tableau « SOC - Vue d'ensemble »](docs/img/demo-grafana.png)

| Splunk : alertes Wazuh dans `hids_wazuh` | DFIR-IRIS : cas d'incident |
|---|---|
| ![Splunk](docs/img/demo-splunk.png) | ![DFIR-IRIS](docs/img/demo-iris.png) |

**Déroulé de démonstration (15 min)** : isolement prouvé → scan puis brute force SSH en direct → alertes Suricata et Zeek → même attaque vue par Wazuh et corrélée → cas IRIS ouvert et attaquant bloqué automatiquement → registre des tests et couche MITRE ATT&CK. Détail pas à pas dans le [guide de démonstration](docs/pdf/Guide-installation-et-demonstration.pdf).

## En chiffres

| 10 VMs | 3 réseaux isolés | 14 scénarios d'attaque | 39 règles maison | 24 recherches Splunk | 6 tableaux Grafana | 43 techniques ATT&CK | 200+ tests |
|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|

## Architecture

![Architecture : 10 machines virtuelles et 3 réseaux](docs/img/architecture.svg)

- **Réseau surveillé** (192.168.10.0/24) : Kali, la cible (DVWA, SSH) et le leurre ; segment isolé, sans adresse sur l'hôte. La sonde y écoute une copie du trafic.
- **Réseau SOC** (192.168.20.0/24) : journaux, API et interfaces web (Splunk, Grafana, IRIS, MISP).
- **Réseau d'administration** (192.168.99.0/24) : Ansible, depuis le contrôleur. Le NAT ne sert qu'à l'installation.

## De l'attaque à l'écran

![Flux de données](docs/img/data_flow.svg)

Chaque capteur produit du JSON, acheminé en TLS mutuel par des forwarders Splunk. L'application **TA-soc-lab** normalise les champs (`src`, `dest`, `signature`…) pour que toutes les recherches parlent la même langue.

<details>
<summary><b>Zoom sur le serveur cible</b> (services, HIDS, pare-feu)</summary>

![Serveur cible](docs/img/target_zoom.svg)
</details>

<details>
<summary><b>Corrélations et score de risque</b></summary>

![Corrélation](docs/img/correlation.svg)
</details>

## Infrastructure as Code

![Chaîne de construction](docs/img/automation.svg)

Un modèle unique (`config/lab.yml`) décrit les machines, les réseaux et les flux autorisés. Vagrant crée les VMs à partir d'images vérifiées (SHA-256) ; Ansible, épinglé, configure chaque service avec **25 rôles** ; **10 contrôles automatiques** vérifient le résultat. Pare-feu nftables généré depuis la matrice des flux, TLS partout grâce à une autorité de certification du laboratoire, aucun secret dans Git.

## Attaques en sécurité

![Enchaînement de sécurité d'une campagne](docs/img/attack_chain.svg)

Aucune attaque sans **isolement prouvé** : NAT coupé sur chaque VM démarrée, sorties de Kali limitées au réseau surveillé, preuve JSON vérifiée avant **chaque** scénario, instantané préalable, verrou de campagne. Les scénarios ne peuvent viser que les machines du laboratoire.

![Les 14 scénarios par tactique ATT&CK](docs/img/kill_chain.svg)

## Extensions

<details open>
<summary><b>Réponse automatisée</b> : soc-responder + DFIR-IRIS + Wazuh</summary>

![Réponse automatisée](docs/img/response.svg)
</details>

<details>
<summary><b>Déception et renseignement</b> : leurre Cowrie, jetons pièges, MISP</summary>

![Déception et CTI](docs/img/deception.svg)
</details>

<details>
<summary><b>Purple team et qualité</b> : mesure continue, intégration continue, Sigma</summary>

![Purple team et CI](docs/img/purple.svg)
</details>

## Démarrage rapide

Prérequis : Windows 11 (ou Linux), 32 Go de RAM, VMware Workstation 17+, Vagrant 2.4 et Vagrant VMware Utility. Le [guide d'installation](docs/pdf/Guide-installation-et-demonstration.pdf) détaille chaque étape depuis un PC vide.

```powershell
git clone https://github.com/omarzairi/soc-lab.git
cd soc-lab
.\lab.cmd init                    # vérifie l'hôte
.\lab.cmd store fetch             # images et paquets épinglés, vérifiés
.\lab.cmd up --profile lite       # crée les 10 machines virtuelles
.\lab.cmd provision               # installe et configure tout le laboratoire
.\lab.cmd verify                  # contrôles automatiques
.\lab.cmd attack all              # isole, attaque, mesure, rapporte
.\lab.cmd creds                   # adresses et identifiants des interfaces web
```

Sous Linux, remplacer `.\lab.cmd` par `./lab.sh`.

| Interface | Adresse |
|---|---|
| Splunk | https://192.168.20.30:8000 |
| Grafana | https://192.168.20.40:3000 |
| DFIR-IRIS | https://192.168.20.50 |
| MISP | https://192.168.20.60 |

## Documentation

| Document | Contenu |
|---|---|
| [Rapport de projet](docs/pdf/Rapport-projet-SOC-ENICarthage.pdf) | rapport complet (16 pages) |
| [Dossier de présentation](docs/pdf/Dossier-presentation-projet.pdf) | présentation illustrée pour la soutenance |
| [Guide d'installation et de démonstration](docs/pdf/Guide-installation-et-demonstration.pdf) | du PC vide à la démonstration |
| [`docs/fr/`](docs/fr/) | architecture, contrats entre composants, fiche de chaque outil, recette |

## Structure du dépôt

| Dossier | Contenu |
|---|---|
| `config/` | modèle du laboratoire (`lab.yml`), artefacts épinglés |
| `ansible/` | 25 rôles, playbooks par lot, vérifications |
| `detections/` | règles Suricata, scripts Zeek, règles Wazuh, applications Splunk, Sigma |
| `purple/` | lanceur d'attaques et scénarios |
| `services/soc-responder/` | service de réponse automatisée (FastAPI) |
| `dashboards/grafana/` | tableaux de bord générés |
| `scripts/` | outil `lab` (PowerShell et Bash), contrôles qualité |
| `tests/` | tests automatisés (pytest) |

> Projet académique. Les outils offensifs ne sont utilisés que contre les machines de ce laboratoire, isolé d'Internet pendant les attaques.
