# SOC de laboratoire — ENICarthage 3 INFO (édition 4 membres)

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)

Centre d'opérations de sécurité (SOC) de laboratoire **entièrement automatisé et
portable** : une commande construit dix machines virtuelles, les configure, les
isole d'Internet, lance des attaques reproductibles depuis Kali Linux, mesure ce
que le SOC a détecté et produit le registre des tests.

Le socle du cahier des charges (lots 1 à 6) est complété par **trois extensions**
qui ferment la boucle *détecter → répondre → apprendre* :

| Extension | Contenu |
|---|---|
| **Lot 7 : réponse automatisée** | DFIR-IRIS (gestion de cas) + `soc-responder` (service maison : enrichissement, création de cas, confinement de l'attaquant via Wazuh, garde-fous, MTTD/MTTR) |
| **Lot 8 : validation continue** | Lanceur *purple team* : scénarios en YAML, tests Atomic Red Team, délais de détection mesurés, couche ATT&CK Navigator, règles Sigma, intégration continue |
| **Lot 9 : déception et renseignement** | Leurre SSH Cowrie, jetons pièges, MISP alimentant Suricata, Zeek et Splunk |

- Cahier des charges : [`Cahier_des_charges_Projet_SOC_3INFO.pdf`](Cahier_des_charges_Projet_SOC_3INFO.pdf)
- Conception approuvée : [`docs/superpowers/specs/2026-11-27-soc-lab-design.md`](docs/superpowers/specs/2026-11-27-soc-lab-design.md)
- Contrats entre composants : [`docs/fr/contrats.md`](docs/fr/contrats.md)

## Architecture

```mermaid
flowchart LR
  subgraph monitored["Réseau surveillé 192.168.10.0/24 (segment isolé, sans hôte)"]
    kali["kali .10<br/>attaquant"]
    target["target .20<br/>Apache + DVWA, SSH"]
    decoy["decoy .30<br/>Cowrie (lot 9)"]
  end
  sensor["sensor<br/>Suricata + Zeek<br/>(écoute sans IP)"]
  subgraph socmgmt["Réseau de gestion SOC 192.168.20.0/24"]
    wazuh["wazuh .10"]
    splunk["splunk .30"]
    grafana["grafana .40"]
    soar["soar .50<br/>IRIS + soc-responder"]
    misp["misp .60"]
    analyste["analyste .1<br/>(hôte physique)"]
  end
  controller["controller .5<br/>Ansible, NTP, AC, purple"]
  kali -- attaques --> target
  kali -.-> decoy
  monitored -. copie du trafic .-> sensor
  target -- agent 1514 --> wazuh
  sensor -- UF 9997 TLS --> splunk
  wazuh -- UF 9997 TLS --> splunk
  grafana -- API 8089 --> splunk
  splunk -- webhook 8443 --> soar
  soar -- réponse active 55000 --> wazuh
  misp -- IOC --> sensor
  analyste --> splunk & grafana & soar & misp
  controller -. SSH/NTP réseau admin 192.168.99.0/24 .-> monitored & socmgmt
```

| VM | Rôle | surveillé | gestion SOC | admin |
|---|---|---|---|---|
| `kali` | attaquant | .10 | — | .210 |
| `target` | serveur cible (Apache/DVWA, SSH, agent Wazuh, auditd) | .20 | .20 | .120 |
| `sensor` | Suricata + Zeek + forwarder Splunk | écoute | .11 | .111 |
| `wazuh` | manager Wazuh + forwarder | — | .10 | .110 |
| `splunk` | Splunk Enterprise | — | .30 | .130 |
| `grafana` | Grafana OSS | — | .40 | .140 |
| `controller` | Ansible, heure du labo, autorité de certification, lanceur purple | — | .5 | .5 |
| `decoy` | leurre Cowrie (lot 9) | .30 | .21 | .121 |
| `soar` | DFIR-IRIS + soc-responder (lot 7) | — | .50 | .150 |
| `misp` | MISP (lot 9) | — | .60 | .160 |

Le plan d'adressage du cahier est conservé à l'identique. Le réseau `admin` est
un ajout justifié : il permet de piloter les VMs **après la coupure du NAT**,
sans placer Kali sur le réseau du SOC. Tout est décrit dans un seul fichier,
[`config/lab.yml`](config/lab.yml), d'où sont générés les VMs, l'inventaire
Ansible, `/etc/hosts`, le pare-feu de chaque machine et la matrice des flux du
rapport.

## Démarrage rapide

Prérequis sur l'hôte : VMware Workstation 17 (ou VirtualBox 7) et Vagrant.
Rien d'autre : Ansible, Python et tous les outils tournent dans les VMs.
Détails : [`docs/fr/installation-hote.md`](docs/fr/installation-hote.md).

```powershell
.\lab.cmd init                    # vérifie l'hôte, crée la clé SSH du laboratoire
.\lab.cmd store fetch             # télécharge les images et paquets épinglés (~10 Go, une fois)
.\lab.cmd up --profile full       # crée et configure toutes les machines
.\lab.cmd verify                  # prouve que tout fonctionne (flux, heure, copie du trafic…)
.\lab.cmd attack all              # isole, prend un instantané, attaque, mesure, rapporte
.\lab.cmd creds                   # adresses et identifiants des interfaces web
```

Sous Linux : `./lab.sh` à la place de `.\lab.cmd`.

| Profil | Hôte | Contenu |
|---|---|---|
| `lite` | 16 Go | le socle complet (7 VMs, ~10 Go), Docker Desktop arrêté |
| `standard` | 32 Go | le socle + une extension à la fois |
| `full` | ≥ 48 Go | tout le laboratoire |

Les extensions s'activent dans `config/lab.yml` (`lots: response / deception / cti`).

### Commandes

| Commande | Effet |
|---|---|
| `lab init` | contrôle des prérequis, clé SSH, état local `.lab/` (hors Git) |
| `lab store fetch \| verify \| export \| import` | magasin d'artefacts épinglés et vérifiés (images Vagrant, paquets Splunk) |
| `lab up [--profile p] [--only vm1,vm2]` | création et provisionnement (idempotent) |
| `lab provision [--tags lot]` | relance Ansible sur tout ou partie |
| `lab verify [isolation]` | vérifications automatiques ; preuve d'isolement en JSON |
| `lab isolate` / `lab connect` | coupe / rétablit le NAT de toutes les VMs |
| `lab attack <scénario…\|all>` | verrou de sécurité → instantané → scénarios → mesures → registre |
| `lab report` | régénère le registre des tests (L4) et la couche ATT&CK |
| `lab snapshot` / `restore <nom>` | instantanés de toutes les VMs |
| `lab creds` / `status` / `halt` / `destroy` | identifiants, état, arrêt, suppression |

## Sécurité des attaques (cahier § 4.7)

Aucune attaque ne peut sortir du laboratoire, et cela est **vérifié par le code**,
pas par la mémoire :

1. le réseau surveillé n'a ni passerelle ni adaptateur côté hôte ;
2. `lab isolate` désactive l'interface NAT de chaque VM et applique à Kali une
   liste blanche de sortie (192.168.10.0/24 uniquement) ;
3. `lab attack` refuse de démarrer si la preuve d'isolement n'est pas fraîche
   et vérifiée (NAT coupé partout, aucune route par défaut, Internet et DNS
   injoignables depuis Kali) ou si aucun instantané préalable n'existe ;
   une VM injoignable fait **échouer** la vérification ;
4. la preuve est enregistrée avec chaque campagne dans le registre des tests.

Les comptes faibles et fichiers pièges de la cible sont **volontaires**,
documentés et limités au laboratoire isolé.

## Couverture du cahier des charges

| Lot | Réalisation | Documentation |
|---|---|---|
| 1 — Infrastructure | VMs depuis `lab.yml`, 3 réseaux, chrony, nftables par flux, copie du trafic vérifiée par tcpdump | [`architecture`](docs/fr/architecture.md), [`plateforme`](docs/fr/composants/plateforme.md) |
| 2 — NIDS | Suricata 8.0 (ET Open + règles locales), Zeek 8.0 (JSON, scripts maison) | [`suricata`](docs/fr/composants/suricata.md), [`zeek`](docs/fr/composants/zeek.md) |
| 3 — HIDS | Wazuh 4.14 (FIM, SCA, auditd, règles locales testées par `wazuh-logtest`) | [`wazuh`](docs/fr/composants/wazuh.md) |
| 4 — SIEM | Splunk 10.6, TLS partout, index dédiés, TA maison, champs normalisés, recherches, alertes, corrélations | [`splunk`](docs/fr/composants/splunk.md), [`recherches SPL`](docs/fr/composants/recherches-spl.md) |
| 5 — Visualisation | Grafana 13 + Infinity → API Splunk, tableaux de bord versionnés | [`grafana`](docs/fr/composants/grafana.md) |
| 6 — Scénarios S1–S5 | exécutés et mesurés par le lanceur purple, registre généré | [`scénarios`](docs/fr/scenarios.md) |
| 7 — Réponse | IRIS + soc-responder | [`soc-responder`](docs/fr/composants/soc-responder.md) |
| 8 — Validation continue | lanceur purple, Atomic Red Team, Sigma, CI | [`purple`](docs/fr/composants/purple.md) |
| 9 — Déception et CTI | Cowrie, jetons pièges, MISP et exports | [`cowrie`](docs/fr/composants/cowrie.md), [`misp`](docs/fr/composants/misp.md) |

Livrables : L2 = ce dépôt (configurations commentées) ; L3 = `dashboards/grafana/`
et l'application Splunk `soc_lab` ; L4 = `reports/register.md` généré ;
L5 = scénario de démonstration [`docs/fr/demo.md`](docs/fr/demo.md).

## Organisation du dépôt

| Dossier | Contenu |
|---|---|
| `config/` | source unique de vérité : topologie (`lab.yml`), artefacts épinglés (`artifacts.tsv`), versions |
| `ansible/` | inventaire dynamique, un rôle par composant, un playbook par lot, vérifications |
| `detections/` | détection *as code* : règles Suricata, scripts Zeek, règles Wazuh, applications Splunk, Sigma, tests |
| `dashboards/grafana/` | tableaux de bord provisionnés (export L3) |
| `purple/` | lanceur de scénarios, scénarios, tests Atomic Red Team |
| `services/soc-responder/` | service de réponse automatisée (lot 7) |
| `scripts/` | CLI de l'hôte, amorçage du contrôleur, contrôles qualité |
| `tools/` | bibliothèque Python `labconfig` (inventaire, pare-feu, matrice des flux) |
| `docs/fr/` | documentation technique (un fichier par composant) |

## Équipe

| Membre | Socle | Extension | Thème |
|---|---|---|---|
| A — Plateforme | lot 1 (automatisation, ICP, isolement, NTP) | lot 8 | « le labo est reproductible et mesurable » |
| B — Réseau | lot 2 (Suricata, Zeek) | lot 9 CTI | « le réseau est surveillé et nourri de renseignement » |
| C — Hôte et SIEM | lots 3 et 4 (Wazuh, Splunk, corrélation) | lot 9 déception | « chaque signal est centralisé et corrélé » |
| D — Visualisation et réponse | lots 5 et 6 (Grafana, scénarios) | lot 7 | « l'analyste voit, décide et agit » |

Chaque membre doit pouvoir expliquer l'ensemble : chaque fichier de
configuration est commenté en français et chaque composant a sa fiche dans
`docs/fr/composants/`.

## Pratiques d'ingénierie

- Versions **épinglées** partout (paquets, images, collections, dépendances
  Python) et artefacts vérifiés par somme de contrôle ; magasin local car le
  registre public HCP Vagrant ferme le 2026-12-31.
- **Aucun secret dans Git** : mots de passe générés aléatoirement dans `.lab/`.
- TLS sur tous les services grâce à une autorité de certification du laboratoire.
- Rôles Ansible idempotents, `ansible-lint` profil *production*, `yamllint`,
  `ruff`, `shellcheck`, tests `pytest`, tests de détection rejoués en CI.
- Commits conventionnels, une préoccupation par commit.

## État d'avancement

Le code est développé sur un PC de 16 Go et **validé sur le PC de test** de
l'équipe (profil `full`) avec la procédure de recette
[`docs/fr/recette.md`](docs/fr/recette.md).
