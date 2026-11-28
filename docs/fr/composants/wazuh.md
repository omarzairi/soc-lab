# Wazuh — détection d'intrusion hôte (lot 3)

## Rôle dans le SOC

Wazuh surveille **l'intérieur des machines** : ce que Suricata et Zeek ne voient
pas (un fichier modifié, un compte créé, un fichier lu). Le manager (`wazuh`,
192.168.20.10) reçoit les événements des agents installés sur la cible et sur le
leurre, les compare à ses règles et écrit les alertes dans
`/var/ossec/logs/alerts/alerts.json`, que le forwarder Splunk envoie dans
l'index `hids_wazuh`.

| Élément | Où | Rôle Ansible |
|---|---|---|
| Manager 4.14.11 | VM `wazuh` | `wazuh_manager` |
| Agents 4.14.11 | `target`, `decoy` | `wazuh_agent` |
| Audit noyau | `target`, `decoy` | `auditd` |
| Règles locales | `detections/wazuh/rules/` | déployées par `wazuh_manager` |
| Cas de test | `detections/tests/wazuh/cases/` | rejoués en CI et par `lab verify hids` |

## Choix et justifications

- **Version 4.14 épinglée** (apt + `hold`). La 5.0, en préversion, supprime
  l'API de réponse active (lot 7), déplace les règles vers l'indexeur et change
  le port 1514 : l'installer par accident casserait le laboratoire.
- **Manager seul**, sans indexeur ni tableau de bord Wazuh : Splunk stocke et
  recherche les alertes (rôle du SIEM dans le cahier). Économie : ~4 Go de RAM.
  La détection de vulnérabilités et le bloc `<indexer>` sont donc désactivés.
- **Configuration du paquet conservée** + un bloc ajouté par Ansible (marqueurs
  `BLOC GÉRÉ PAR ANSIBLE`). Wazuh lit les sections `<ossec_config>` à la suite :
  nos réglages l'emportent, et le fichier montre clairement nos seuls écarts.
- **Enrôlement par mot de passe** (`authd.pass`, généré, hors Git) : un agent
  inconnu ne peut pas s'inscrire.
- **API en HTTPS avec le certificat de l'ICP du laboratoire** : soc-responder
  vérifie l'identité du manager. Le mot de passe par défaut est remplacé au
  premier provisionnement.
- **Compte d'API `soc-responder`** limité à `agent:read` et
  `active-response:command` : moindre privilège.

## Ce que surveille l'agent (cahier 3.2)

| Source | Détail |
|---|---|
| Intégrité des fichiers (FIM) | temps réel sur `/etc`, `/var/www`, `/root/.ssh`, `/home/*/.ssh`, avec le contenu des changements pour `/etc` et `/var/www` |
| Journaux | `auth.log` (SSH, sudo, useradd), Apache `access.log` / `error.log`, `audit.log` |
| Conformité (SCA) | politique CIS Ubuntu 24.04 fournie par Wazuh, au démarrage puis toutes les 12 h |
| Audit noyau | règles du rôle `auditd` (voir [auditd.md](auditd.md)) |

Un journal n'est ajouté que si la configuration du paquet ne le déclare pas
déjà : sinon chaque événement serait compté deux fois.

## Règles locales (cahier 3.3)

Fichier [`detections/wazuh/rules/100-local_rules.xml`](../../../detections/wazuh/rules/100-local_rules.xml),
identifiants 100100 à 100113. Chaque règle hérite d'une règle de l'éditeur
(`if_sid`, `if_group`) pour profiter de son décodage, et porte sa technique
ATT&CK.

| ID | Niveau | Détection | ATT&CK | Logique |
|---|---|---|---|---|
| 100100 | 10 | Brute force SSH | T1110.001 | enfant des règles « échecs répétés » de Wazuh (5712, 5720, 5763, 40111) |
| 100101 | 12 | Connexion réussie après brute force | T1078 | succès d'authentification + 100100 de la même IP dans les 30 min (S3 se joue entre S2 et S4) |
| 100102 | 10 | Création de compte local | T1136.001 | enfant de 5902 (useradd) |
| 100103 | 12 | Fichier PHP dans `/var/www` | T1505.003 | FIM (550/554) + extension exécutable |
| 100104 | 10 | Injection SQL / outil dans Apache | T1190 | enfant de 31100 + motifs SQL et User-Agent d'outils |
| 100105 | 13 | Lecture d'un jeton piège | T1552.001 | clé d'audit `honeytoken` |
| 100106 | 10 | Persistance cron | T1053.003 | clé `cron_persist` |
| 100107 | 10 | `authorized_keys` modifié | T1098.004 | clé `ssh_keys` |
| 100108 | 12 | Accès à `/etc/shadow` | T1003.008 | clé `shadow_access`, sauf outils d'authentification |
| 100109 | 12 | Bit setuid posé | T1548.001 | clé `setuid` |
| 100110 | 12 | Effacement de journaux | T1070.002 | clé `log_tamper` |
| 100111 | 12 | Shell inversé | T1059.004 | clé `reverse_shell` (connect() IPv4 d'un shell) |
| 100112 | 10 | Outil téléchargé vers `/tmp` | T1105 | clé `exec_tools` + destination temporaire |
| 100113 | 10 | Pulvérisation de mots de passe | T1110.003 | 6 tentatives sur des comptes inexistants (5710), même IP, 5 min |

**Tests** : chaque règle a au moins un cas dans `cases/local.yml` (vrai journal
au format d'Ubuntu 24.04). `run.sh` lance le conteneur officiel du manager
4.14.11, y charge nos règles, vérifie la configuration (`wazuh-analysisd -t`)
et rejoue chaque cas dans `wazuh-logtest` par sa socket (le protocole utilisé
par l'API `PUT /logtest`). Une session par cas permet de tester les règles de
fréquence. La règle 100103 (événement FIM) ne passe pas par logtest : elle est
testée de bout en bout par `lab verify hids` (dépôt d'un fichier PHP inoffensif).

## Réponse active

- **Lot 3.4 (optionnel du cahier)** : `firewall-drop` sur la règle 100100,
  180 s. Désactivée par défaut (`settings.wazuh_active_response` dans
  `config/lab.yml`) car un blocage automatique couperait Kali pendant les
  scénarios suivants ; à activer pour la démonstration de ce point.
- **Lot 7** : script `lab-block` déclenché par soc-responder via l'API :
  `PUT /active-response?agents_list=<id>` avec
  `{"command": "!lab-block", "arguments": ["add", "<ip>", "<ttl>"]}`.
  Le script ajoute l'adresse à l'ensemble nftables `inet lab_block blocked`,
  dont chaque élément **expire tout seul**, et refuse les réseaux de gestion et
  d'administration. `["release"]` lève tous les blocages.

## Vérification

```text
lab verify hids
```

Contrôle les agents actifs, rejoue tous les cas de test sur le manager et
dépose un faux web shell pour prouver la détection en temps réel.

## Dépannage

| Symptôme | Piste |
|---|---|
| Agent absent de `agent_control -l` | `/var/ossec/logs/ossec.log` sur l'agent ; flux `wazuh-agent` 1514/1515 dans `config/lab.yml` ; mot de passe `authd.pass` identique |
| Le manager ne redémarre pas après un changement de règles | le handler lance `wazuh-analysisd -t` : lire l'erreur qu'il affiche |
| Pas d'alerte FIM | `realtime="yes"` dans le bloc Ansible d'`ossec.conf` de l'agent ; inotify (`/proc/sys/fs/inotify/max_user_watches`) |

## Questions probables du jury

- *Pourquoi ne pas utiliser le tableau de bord Wazuh ?* Le cahier impose Splunk
  comme SIEM ; l'indexeur Wazuh doublerait le stockage et la RAM.
- *Comment savez-vous que vos règles fonctionnent ?* Elles sont rejouées à
  chaque modification en CI dans le moteur exact (conteneur 4.14.11), puis
  vérifiées sur le laboratoire, puis par les scénarios d'attaque.
- *Quelle différence entre FIM et auditd ?* La FIM dit **qu'un fichier a
  changé** (empreinte) ; auditd dit **qui a fait quoi** (programme, utilisateur,
  appel système), y compris une simple lecture.

## À vérifier sur le PC de test

- Identifiants des règles parentes (5712, 5720, 5763, 40111, 5902, 31100, 80700)
  dans le jeu de règles 4.14 : confirmés automatiquement par la CI (logtest).
- Prise en compte du joker `/home/*/.ssh` dans `<directories>` par la FIM.
- Format des messages de la réponse active venant de l'API (`extra_args`).
