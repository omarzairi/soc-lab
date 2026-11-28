# Contrats partagés entre composants

Ce document fixe les **noms et formats communs** à plusieurs composants du
laboratoire : variables Ansible, chemins, index et champs Splunk, identifiants
de règles, formats d'échange. Chaque composant peut évoluer librement **à
l'intérieur** de son périmètre, mais tout ce qui figure ici est une interface :
le modifier impose de mettre à jour tous ses utilisateurs (listés à chaque
section). Les valeurs Ansible correspondantes sont dans
`ansible/inventory/group_vars/all/` (`lab.yml`, `soc.yml`, `secrets.yml`).

---

## 1. Conventions de code

| Sujet | Règle |
|---|---|
| Langue | **Commentaires et documentation en français** ; identifiants (variables, rôles, fichiers) en anglais. |
| Ansible | Modules en nom complet (`ansible.builtin.copy`). Chaque tâche a un nom en français commençant par une majuscule. `ansible-lint` profil **production** (`.ansible-lint`) et `yamllint` (`.yamllint.yml`) doivent passer. |
| Variables de rôle | Préfixées par le nom du rôle (`splunk_uf_monitors`, `wazuh_agent_localfiles_extra`) : règle `var-naming[no-role-prefix]`. Les variables partagées commencent par `lab_` (plateforme) ou `soc_` (SOC) et viennent de l'inventaire. |
| Idempotence | Une deuxième exécution donne `changed=0`. `command`/`shell` toujours avec `creates`, `removes` ou `changed_when`. Pas de `state: latest`. |
| Fichiers | `mode` explicite en chaîne (`"0644"`). Les fichiers de configuration générés commencent par un en-tête `# Géré par Ansible (rôle <nom>) : ne pas modifier à la main.` et expliquent chaque réglage. Validation avant rechargement quand l'outil le permet (`validate:`). |
| Versions | Toute version vient de `config/versions.yml` (variable `lab_versions`) ou d'un `defaults/main.yml` commenté ; paquets apt épinglés (`nom=version`) et maintenus (`dpkg_selections: hold`) quand une mise à jour casserait le lab. Images de conteneurs avec étiquette fixe (jamais `latest`). |
| Secrets | Jamais dans Git. Uniquement les variables de `secrets.yml` (fichiers générés dans `.lab/secrets/` du contrôleur). `no_log: true` sur les tâches qui les manipulent. |
| Tags | Chaque play a le tag de son lot (`platform`, `nids`, `hids`, `siem`, `dashboards`, `response`, `deception`, `cti`, `purple`) et du composant. |
| Python | 3.12 (contrôleur, CI, conteneurs). `ruff` (configuration `pyproject.toml`) ; tests `pytest`. Bibliothèque standard autant que possible. |
| Shell | `#!/usr/bin/env bash`, `set -euo pipefail`, propre à `shellcheck`, fins de ligne LF. |
| Documentation | Un fichier `docs/fr/composants/<composant>.md` par composant : rôle dans le SOC, choix et justification, fichiers de configuration expliqués, vérification, dépannage, questions probables du jury. |

## 2. Inventaire (fourni par `ansible/inventory/lab_inventory.py`)

Par machine :

| Variable | Exemple | Sens |
|---|---|---|
| `ansible_host` | `192.168.99.111` | adresse sur le réseau d'administration |
| `lab_nics` | `{admin: 192.168.99.111, socmgmt: 192.168.20.11}` | adresses IP par réseau (la carte d'écoute n'en a pas) |
| `lab_firewall_rules` | `[{net, saddr, proto, ports, flow}]` | flux entrants autorisés (rôle `nftables`) |
| `lab_segment_macs` | `{monitored: 00:50:56:3a:10:14}` ou `{capture: …:fe}` | MAC des cartes non gérées par Vagrant |

Pour tout le laboratoire : `lab_ips` (`lab_ips.splunk.socmgmt` = `192.168.20.30`),
`lab_lots` (`lab_lots.response`…), `lab_settings`, `lab_networks`,
`lab_hosts_entries`, `lab_artifacts` (`lab_artifacts['splunk-enterprise'].relpath`…),
`lab_versions` (`lab_versions.wazuh`…), `lab_profile`, `lab_provider`.

Groupes Ansible (de `config/lab.yml`) : `attackers` (kali), `monitored_hosts`
(target, decoy), `wazuh_agents` (target, decoy), `sensors` (sensor),
`forwarders` (sensor, wazuh, decoy), `wazuh_manager`, `splunk`, `grafana`,
`decoys`, `soar`, `misp`, `docker_hosts` (decoy, soar, misp), `controller`.

Réglages `lab_settings` : `wazuh_active_response` (bool, défaut `false`),
`response_containment` (`dry-run` | `enabled`), `response_block_ttl_s` (300).

## 3. Noms, interfaces et chemins sur les machines

- Noms DNS (fichier `/etc/hosts`, rôle `common`) : `<vm>` et `<vm>.socmgmt`
  = adresse de gestion SOC ; `<vm>.admin` ; `<vm>.monitored`. Kali n'a pas
  d'adresse de gestion : `kali` = `192.168.10.10`.
- Interfaces renommées par le rôle `lab_network` : **`mon0`** (réseau surveillé :
  kali, target, decoy) et **`capture0`** (écoute de la sonde, sans IP).
- `/etc/lab/` : configuration propre au laboratoire ; `/etc/lab/nat_iface`
  (interface NAT de provisionnement), `/etc/lab/pki/` (certificats).
- Zone horaire **UTC** partout ; heure servie par le contrôleur (chrony).
- Dépôt monté **uniquement** sur le contrôleur (`/vagrant`) ; les rôles lisent
  les fichiers à déployer avec des chemins relatifs à `lab_repo_dir`
  (ex. `src: "{{ lab_detections_dir }}/suricata/local.rules"`).

## 4. Pare-feu (rôle `nftables`)

- Table `inet lab`, politique `drop` en entrée et en transit, construite depuis
  `lab_firewall_rules`. Les règles portent sur les **adresses**, jamais sur les
  noms d'interface. Le rôle ne fait **jamais** `flush ruleset` (Docker gère ses
  propres tables).
- Hôtes `docker_hosts` : la chaîne `forward` accepte le trafic des ponts Docker
  et, pour chaque flux autorisé, le trafic redirigé vers un conteneur
  (`ct status dnat`, port d'origine). Un conteneur publié sur un port listé
  dans la matrice des flux est donc joignable, et seulement par les sources
  autorisées.
- Points d'extension (variables d'hôte ou de groupe, listes de règles nft
  brutes, chacune précédée d'un commentaire) : `nftables_extra_input_rules`,
  `nftables_extra_prerouting_rules` (chaîne `nat` de priorité `dstnat`).
  Exemple : le leurre redirige `192.168.10.30:22` vers Cowrie sur `2222`.
- Toute nouvelle communication entre machines s'ajoute dans la section
  `flows` de `config/lab.yml`, jamais directement dans un rôle.

## 5. Secrets (`group_vars/all/secrets.yml`)

`splunk_admin_password`, `splunk_svc_{grafana,runner,responder}_password`,
`wazuh_enrollment_password`, `wazuh_api_admin_password`,
`wazuh_api_responder_password`, `grafana_admin_password`, `dvwa_db_password`,
`iris_admin_password`, `iris_admin_api_key`, `iris_db_password`,
`iris_secret_key`, `iris_password_salt`, `soar_webhook_token`,
`soar_admin_token`, `misp_admin_password`, `misp_admin_key` (40 caractères),
`misp_db_password`, `misp_db_root_password`, `misp_encryption_key`,
`misp_redis_password`.

Jetons d'API Splunk : créés par le rôle `splunk` (une seule fois, si le fichier
n'existe pas) et écrits sur le contrôleur dans les fichiers
`soc_splunk_token_files.{grafana,runner,responder}` ; les clients les lisent
avec `lookup('ansible.builtin.file', soc_splunk_token_files.grafana)`.

## 6. ICP du laboratoire (rôle `lab_pki`)

Une autorité de certification propre au laboratoire (clé dans
`.lab/secrets/pki/`, hors Git) signe un certificat par machine (toutes sauf Kali).

| Fichier (variable) | Droits | Contenu |
|---|---|---|
| `/etc/lab/pki/ca.crt` (`lab_pki_ca_cert`) | 0644 | AC, aussi installée dans le magasin système (`update-ca-certificates`) |
| `/etc/lab/pki/host.key` (`lab_pki_host_key`) | 0640 root:lab-pki | clé privée, générée **sur** la machine |
| `/etc/lab/pki/host.crt` (`lab_pki_host_cert`) | 0644 | certificat de la machine |
| `/etc/lab/pki/host-fullchain.crt` (`lab_pki_host_fullchain`) | 0644 | certificat + AC (nginx, Grafana) |
| `/etc/lab/pki/host.pem` (`lab_pki_host_pem`) | 0640 root:lab-pki | certificat + clé + AC (format Splunk) |

Noms couverts : `<vm>`, `<vm>.socmgmt`, `<vm>.admin` et toutes ses adresses IP.
Groupe `lab-pki`, **GID 2900** : les rôles ajoutent leur utilisateur de service
(`splunk`, `splunkfwd`, `grafana`, `wazuh`…) au groupe ; les conteneurs
reçoivent `group_add: ["2900"]`. Les clients vérifient toujours TLS avec
`lab_pki_ca_cert` (jamais `verify: false`).

## 7. Services et URL (`group_vars/all/soc.yml`)

| Service | URL | Machine | Remarque |
|---|---|---|---|
| Splunk REST | `https://splunk.socmgmt:8089` | splunk | jetons d'API (en-tête `Authorization: Bearer`) |
| Splunk Web | `https://splunk.socmgmt:8000` | splunk | analyste |
| Réception S2S | `splunk.socmgmt:9997` (TLS) | splunk | forwarders |
| Grafana | `https://grafana.socmgmt:3000` | grafana | analyste |
| API Wazuh | `https://wazuh.socmgmt:55000` | wazuh | certificat de l'ICP |
| DFIR-IRIS | `https://soar.socmgmt` (443) | soar | analyste, soc-responder |
| soc-responder | `https://soar.socmgmt:8443` | soar | webhook Splunk, API d'administration |
| MISP | `https://misp.socmgmt` (443) | misp | analyste, exports, soc-responder |

Les conteneurs n'héritent pas de `/etc/hosts` : les fichiers compose déclarent
`extra_hosts` (ex. `splunk.socmgmt:192.168.20.30`) à partir de `lab_ips`, et
montent `lab_pki_ca_cert` en lecture seule.

## 8. Splunk

### 8.1 Index (`soc_indexes`)

`nids_suricata`, `nids_zeek`, `hids_wazuh` (cahier) ; `deception`, `cti`,
`soar`, `purple`, `soc_risk` (extensions ; `soc_risk` = index de synthèse du
score de risque).

### 8.2 Sources collectées par les Universal Forwarders

Chaque groupe producteur déclare ses fichiers dans `splunk_uf_monitors`
(liste de `{path, index, sourcetype}`), dans **un seul** fichier de variables
de groupe, et `splunk_uf_extra_groups` (groupes Unix donnant la lecture des
journaux à l'utilisateur `splunkfwd`).

| Groupe (fichier `group_vars/`) | Fichier | Index | Sourcetype |
|---|---|---|---|
| `sensors.yml` | `/var/log/suricata/eve.json` | `nids_suricata` | `suricata:eve` |
| `sensors.yml` | `/opt/zeek/logs/current/<log>.log` pour conn, dns, http, ssh, ssl, notice, weird, files, intel, software | `nids_zeek` | `zeek:<log>` (ex. `zeek:conn`) |
| `wazuh_manager.yml` | `/var/ossec/logs/alerts/alerts.json` | `hids_wazuh` | `wazuh:alerts` |
| `decoys.yml` | `/var/log/cowrie/cowrie.json` | `deception` | `cowrie:json` |

Événements écrits par API (point `POST /services/receivers/simple?index=…&sourcetype=…`
sur 8089, jeton d'API) : `soar:audit` (index `soar`), `purple:result` (index
`purple`). Lookups : `attack_mapping.csv`, `misp_ioc.csv` (application `soc_lab`).

Analyse JSON : `INDEXED_EXTRACTIONS = json` sur les forwarders, `KV_MODE = none`
sur la tête de recherche (application `TA-soc-lab`, déployée sur les deux).

### 8.3 Champs normalisés (style CIM)

Une même recherche fonctionne sur toutes les sources grâce à ces champs
(`FIELDALIAS`/`EVAL` dans `TA-soc-lab`) :

| Champ | `suricata:eve` | `zeek:*` | `wazuh:alerts` | `cowrie:json` |
|---|---|---|---|---|
| `src` / `src_port` | `src_ip` / `src_port` | `id.orig_h` / `id.orig_p` | `data.srcip` / `data.srcport` | `src_ip` / `src_port` |
| `dest` / `dest_port` | `dest_ip` / `dest_port` | `id.resp_h` / `id.resp_p` | `data.dstip` (sinon `agent.ip`) | `dst_ip` / `dst_port` |
| `transport` | `proto` (minuscules) | `proto` | — | `tcp` |
| `signature` | `alert.signature` | `note` (notice), `msg` | `rule.description` | `eventid` |
| `signature_id` / `rule_id` | `alert.signature_id` | `note` | `rule.id` | `eventid` |
| `severity` | `alert.severity` 1→`high`, 2→`medium`, 3→`low` | `medium` (notice) | `rule.level` ≥12 `critical`, ≥8 `high`, ≥5 `medium`, sinon `low` | `cowrie.login.success`/`cowrie.command.input` → `high`, sinon `medium` |
| `severity_id` | `alert.severity` | — | `rule.level` | — |
| `user` | — | — (`ssh.log` ne contient aucun compte : SSH est chiffré) | `data.dstuser` (sinon `data.srcuser`) | `username` |
| `agent` | `host` | `host` | `agent.name` | `host` |
| `vendor_product` | `suricata` | `zeek` | `wazuh` | `cowrie` |
| `mitre_technique_id` | `alert.metadata.mitre_technique_id{}` | lookup | `rule.mitre.id{}` | lookup |

`src` désigne toujours l'attaquant (le client) : pour les SID Suricata 1000009
et 1000012, qui reconnaissent la réponse du serveur, `src`/`dest` et
`src_port`/`dest_port` sont inversés par rapport au paquet.

### 8.4 Recherches enregistrées (application `soc_lab`)

Noms **stables** (ASCII), utilisés comme déclencheurs par soc-responder, comme
détections attendues par le lanceur purple et par Grafana.

| Nom | Type | Logique (résumé) |
|---|---|---|
| `SOC-ALR-01 Scan de ports` | alerte | SID 1000001 ou notice Zeek `SOCLab::Port_Scan` |
| `SOC-ALR-02 Brute force SSH` | alerte | Wazuh 100100 / SID 1000007 / notice `SSH::Password_Guessing` |
| `SOC-ALR-03 Modification FIM` | alerte | Wazuh syscheck (`rule.groups{}=syscheck`) sur fichiers surveillés |
| `SOC-ALR-04 Suricata severite 1` | alerte | `alert.severity=1` |
| `SOC-ALR-05 Attaque web` | alerte | SID 1000002–1000006, Wazuh 100104, notices `SOCLab::SQL_Injection`/`HTTP_Attack_Tool` |
| `SOC-ALR-06 Creation de compte` | alerte | Wazuh 100102 |
| `SOC-ALR-07 Web shell` | alerte | Wazuh 100103 |
| `SOC-ALR-08 Jeton piege lu` | alerte (lot 9) | Wazuh 100105 ou SID 1000009 |
| `SOC-ALR-09 Interaction leurre` | alerte (lot 9) | index `deception` ou Wazuh 100120–100122 |
| `SOC-ALR-10 IOC MISP` | alerte (lot 9) | intel Zeek (`misp.intel` : adresses, domaines, empreintes de fichiers), règle Suricata issue de MISP, ou `src`/`dest`/`query`/`user_agent` de Zeek (conn, dns, http) présent dans le lookup `misp_ioc` ; les empreintes ne sont vues que par l'intel Zeek, pas par le lookup |
| `SOC-ALR-11 Inondation SYN` | alerte | SID 1000008 |
| `SOC-COR-01 Scan puis brute force` | corrélation (cahier) | même `src` : scan Suricata/Zeek **et** échecs SSH Wazuh en 10 min (`stats` multi-index, pas de `join`) |
| `SOC-COR-02 Score de risque` | corrélation avancée | somme de risque par `src` sur 30 min ≥ seuil **et** ≥ 2 techniques distinctes couvrant ≥ 2 tactiques (index `soc_risk`) |
| `SOC-RSK-01 Alimentation risque` | planifiée | écrit les détections pondérées dans `soc_risk` (`collect`) |
| `SOC-RPT-01` à `SOC-RPT-xx` | rapports | recherches d'analyse (≥ 10 recherches au total avec les alertes) |

Alertes : planification toutes les minutes sur une fenêtre glissante, champs
`src`, `dest`, `signature`, `rule_id`, `severity`, `count`, `first_time`,
`last_time` dans le résultat, suppression des doublons par `src`.

Rôles et comptes de service : `lab_readonly` (recherche sur les index SOC) →
`svc_grafana` ; `lab_writer` (recherche + écriture par `receivers/simple`) →
`svc_runner`, `svc_responder`.

### 8.5 Envoi des alertes à soc-responder (lot 7)

Action d'alerte personnalisée `soc_responder` de l'application `soc_lab`
(activée seulement si `lab_lots.response`), qui vérifie TLS avec l'AC du
laboratoire. Elle envoie `POST https://soar.socmgmt:8443/hooks` avec l'en-tête
`Authorization: Bearer <soar_webhook_token>` (jeton lu dans
`etc/apps/soc_lab/local/soc_responder.token`, 0600 : jamais dans l'URL ni dans
un paramètre lisible par l'API REST de Splunk) et le corps JSON du webhook
standard de Splunk :

```json
{"search_name": "SOC-ALR-02 Brute force SSH", "sid": "scheduler__…", "app": "soc_lab",
 "owner": "nobody", "results_link": "https://splunk.socmgmt:8000/…",
 "result": {"src": "192.168.10.10", "dest": "192.168.10.20", "signature": "…",
            "rule_id": "100100", "severity": "high", "count": "27",
            "first_time": "1764300000", "last_time": "1764300042"}}
```

## 9. Identifiants de détection

### 9.1 Suricata (`detections/suricata/local.rules`, SID 1000001+)

| SID | Détection | ATT&CK |
|---|---|---|
| 1000001 | Scan de ports SYN (seuil par source) | T1046 |
| 1000002 | Injection SQL dans l'URI HTTP | T1190 |
| 1000003 | Injection SQL dans le corps HTTP | T1190 |
| 1000004 | User-Agent sqlmap | T1190 |
| 1000005 | User-Agent Nikto | T1595.002 |
| 1000006 | User-Agent Hydra (HTTP) | T1110 |
| 1000007 | Brute force SSH (débit de nouvelles connexions) | T1110.001 |
| 1000008 | Inondation SYN limitée (S5) | T1498.001 |
| 1000009 | Jeton piège (`AKIALABHONEYTKN00001`) transmis sur le réseau | T1552.001 |
| 1000010 | Shell inversé (cible → Kali:4444) | T1059.004 |
| 1000011 | Téléchargement d'un script .sh par curl/wget | T1105 |
| 1000012 | Rafale de réponses HTTP 404 (énumération web) | T1595.003 |
| 1000013–1000019 | Réservés | — |

Fichier vide `misp.rules` toujours présent dans le dossier de règles et chargé
(alimenté par le lot 9).

### 9.2 Zeek (`detections/zeek/site/`)

Module `SOCLab`, notices : `SOCLab::Port_Scan`, `SOCLab::SSH_Bruteforce`,
`SOCLab::HTTP_Attack_Tool`, `SOCLab::SQL_Injection`. Notice intégrée réglée :
`SSH::Password_Guessing`. Framework Intel : fichier
`/opt/zeek/share/zeek/site/lab/intel/misp.intel` (en-tête seul au départ,
alimenté par le lot 9) chargé par `Intel::read_files`.

### 9.3 Wazuh (`detections/wazuh/rules/*.xml`, `detections/wazuh/decoders/*.xml`)

Le rôle `wazuh_manager` déploie **tous** les fichiers de ces dossiers.
`100-local_rules.xml` (lot 3), `120-deception_rules.xml` (lot 9).

| ID | Détection | ATT&CK |
|---|---|---|
| 100100 | Échecs SSH répétés depuis une même source | T1110.001 |
| 100101 | Connexion SSH réussie après un brute force (même source) | T1078 |
| 100102 | Création d'un compte local | T1136.001 |
| 100103 | Fichier PHP déposé dans `/var/www` | T1505.003 |
| 100104 | Injection SQL / outil d'attaque dans les journaux Apache | T1190 |
| 100105 | Lecture d'un jeton piège (auditd, niveau 13) | T1552.001 |
| 100106 | Persistance par cron | T1053.003 |
| 100107 | Modification de `authorized_keys` | T1098.004 |
| 100108 | Accès à `/etc/shadow` | T1003.008 |
| 100109 | Bit setuid positionné | T1548.001 |
| 100110 | Effacement ou troncature de journaux | T1070.002 |
| 100111 | Shell inversé | T1059.004 |
| 100112 | Téléchargement d'outil vers un dossier temporaire | T1105 |
| 100113 | Pulvérisation de mots de passe (plusieurs comptes, même source) | T1110.003 |
| 100120 | Cowrie : tentative de connexion au leurre | T1021.004 |
| 100121 | Cowrie : connexion réussie au leurre | T1021.004 |
| 100122 | Cowrie : commande exécutée sur le leurre | T1059.004 |

Clés auditd (rôle `auditd`, `-k <clé>`) : `honeytoken`, `shadow_access`,
`identity`, `cron_persist`, `ssh_keys`, `setuid`, `log_tamper`,
`webroot_write`, `exec_tools`, `reverse_shell` (connect() d'un shell). Variable du rôle `wazuh_agent` pour ajouter des
journaux : `wazuh_agent_localfiles_extra` (liste de `{location, log_format}`),
définie seulement dans `group_vars/decoys.yml`.

### 9.4 Correspondance ATT&CK

Chaque propriétaire écrit un fragment `detections/attack/<source>.csv`
(`suricata.csv`, `zeek.csv`, `wazuh.csv`, `deception.csv`, `splunk.csv`)
avec l'en-tête :

```
source,detection_id,detection_name,technique_id,technique_name,tactic
suricata,1000001,Scan de ports SYN,T1046,Network Service Discovery,discovery
```

`tactic` = nom court ATT&CK (`reconnaissance`, `initial-access`, `execution`,
`persistence`, `privilege-escalation`, `defense-evasion`, `credential-access`,
`discovery`, `lateral-movement`, `collection`, `command-and-control`,
`exfiltration`, `impact`), plusieurs séparés par `|`. `scripts/tools/build_attack_lookup.py`
les assemble en `detections/splunk/apps/soc_lab/lookups/attack_mapping.csv`
(la CI vérifie que le fichier est à jour).

## 10. Valeurs pièges et comptes de démonstration (`soc.yml`)

- Compte faible de la cible (S2/S4) : `soc_weak_user` = `webadmin`,
  `soc_weak_password` = `azerty123` (présent dans `purple/wordlists/ssh-passwords.txt`),
  membre de `sudo`. Intentionnel, documenté, limité au laboratoire isolé.
- `soc_honeytokens` : fausse clé `AKIALABHONEYTKN00001`, faux identifiants de
  base de données `backup` / `Backup2026!` sur `backup01` (= leurre
  192.168.10.30). Fichiers pièges sur la cible : `/var/www/html/backup/.env`
  (accessible en HTTP : c'est l'appât après S3), `/home/webadmin/.aws/credentials`,
  `/opt/deploy/id_rsa_deploy`. Cowrie accepte `backup` / `Backup2026!`.

## 11. Lanceur purple (lot 6/8) et sécurité des attaques

- Commandes sur le contrôleur (depuis `/vagrant`, Python du venv) :
  `python -m purple attack <scénario…|all>`, `python -m purple report`,
  `python -m purple list`. Appelées par `lab-run --attack …` / `--report`.
- Verrou d'attaque : `/vagrant/.lab/attack.lock` (créé pendant une campagne ;
  `lab connect` refuse de rétablir le NAT tant qu'il existe).
- Preuve d'isolement : `/vagrant/reports/isolation/<horodatage>.json` et
  `latest.json` = `{"verified": bool, "timestamp": "…Z", "hosts": {nom:
  {"reachable": bool, "nat_down": bool, "default_route": bool,
  "egress_blocked": bool|null}}}`. Le lanceur refuse de démarrer si
  `verified` n'est pas vrai ou si la preuve a plus de 15 minutes.
- Instantané préalable : `/vagrant/.lab/snapshots/pre-attack.json` =
  `{"name": "pre-attack", "created": "…Z", "vms": [...]}`, écrit par la CLI de
  l'hôte après `vagrant snapshot save`. Le lanceur exige un instantané de
  moins de 12 heures.
- Résultats : événements `purple:result` (index `purple`) avec `run_id`,
  `scenario_id`, `technique_id`, `detection` (nom de la détection attendue),
  `source` (suricata|zeek|wazuh|splunk|cowrie), `t0`, `first_event_time`,
  `detection_delay_s`, `ingestion_lag_s`, `status` (`detected`|`partial`|`missed`),
  `false_positive` (bool), `isolation_verified` ; fichiers
  `reports/register.md`, `reports/register.csv` (L4),
  `reports/attack-navigator-layer.json` (ATT&CK v20, format de couche 4.5).

## 12. soc-responder (lot 7)

- Entrées : `POST /hooks` avec `Authorization: Bearer <soar_webhook_token>` (§ 8.5, source autorisée : Splunk seul) ;
  administration avec `Authorization: Bearer <soar_admin_token>` :
  `GET|PUT /api/v1/mode` (`{"containment": "enabled"|"dry-run"}`),
  `POST /api/v1/release` (lève les blocages posés), `GET /healthz`.
- Journal d'audit `soar:audit` (index `soar`) : `event_type`
  (`received`|`enriched`|`case`|`contained`|`released`|`shared`|`skipped`|`error`),
  `playbook`, `search_name`, `src`, `dest`, `alert_time`, `received_time`,
  `action_time`, `mttr_s` (`action_time` − `alert_time`, pour `contained`),
  `mode`, `result`, `case_id`, `detail`.
- Garde-fous : jamais de blocage d'une adresse de `socmgmt`, `admin` ou de la
  liste blanche ; mode `dry-run` par défaut (`lab_settings.response_containment`) ;
  blocage limité à `lab_settings.response_block_ttl_s` ; une seule action par
  (alerte, source) dans la fenêtre de suppression.

## 13. Exports MISP (lot 9)

Rôle `misp_export` sur la sonde et sur Splunk (tâches planifiées systemd,
`POST /attributes/restSearch` avec la clé d'API) :

| Destination | Fichier | Rechargement |
|---|---|---|
| Suricata | `/var/lib/suricata/rules/misp.rules` (ou le dossier de règles configuré, même nom) | `suricatasc -c reload-rules` |
| Zeek | `/opt/zeek/share/zeek/site/lab/intel/misp.intel` | relu automatiquement par Intel |
| Splunk | `/opt/splunk/etc/apps/soc_lab/lookups/misp_ioc.csv` (`ioc,type,event_id,category,comment`) | aucun (lookup) |

## 14. Conteneurs (hôtes `docker_hosts`)

Rôle `docker` : paquets Ubuntu `docker.io` et `docker-compose-v2`. Chaque
application vit dans `/opt/<application>/` (`compose.yml`, `.env` en 0600) et
est lancée avec `community.docker.docker_compose_v2`. Ports publiés sur
l'adresse `socmgmt` de la machine uniquement (ex. `192.168.20.50:443:443`).

## 15. Tests de détection (CI et `lab test`)

Points d'entrée, chacun autonome (code de sortie 0 = succès) et documenté :

| Script | Vérifie |
|---|---|
| `detections/tests/suricata/run.sh` | `suricata -T` + rejeu des pcaps → SID attendus |
| `detections/tests/zeek/run.sh` | scripts Zeek sur les pcaps → notices attendues |
| `detections/tests/wazuh/run.sh` | `wazuh-logtest` (conteneur `wazuh/wazuh-manager:4.14.11`) → règles attendues |
| `detections/sigma/check.sh` | conversion Sigma → SPL à jour avec le pipeline du laboratoire |
| `services/soc-responder` : `pytest` | service de réponse |
| `pytest` à la racine | labconfig, inventaire, lanceur purple, outils |

Pcaps de test : `detections/tests/pcaps/*.pcap`, générés de façon déterministe
par `detections/tests/pcaps/generate.py` (scapy), complétés par les captures
réelles de la sonde pendant les campagnes.

## 16. Compléments d'interface

### 16.1 Confinement par Wazuh (lots 3.4 et 7)

- **Lot 3.4 (cahier, optionnel)** : réponse active native `firewall-drop` sur la
  règle 100100, 180 s, activée seulement si `lab_settings.wazuh_active_response`.
- **Lot 7** : le rôle `wazuh_agent` installe sur chaque agent le script de
  réponse active **`lab-block`** (`/var/ossec/active-response/bin/lab-block`,
  root:wazuh 0750) et la table nftables `inet lab_block` (ensemble `blocked`
  de type `ipv4_addr` avec `flags timeout`, chaîne d'entrée qui rejette
  `ip saddr @blocked`). Le rôle `nftables` ne touche jamais à cette table.
  soc-responder l'appelle par l'API du manager :
  `PUT /active-response?agents_list=<id>` avec
  `{"command": "!lab-block", "arguments": ["add", "<ip>", "<ttl_s>"]}`
  (blocage avec expiration native de l'élément nftables) ou
  `{"command": "!lab-block", "arguments": ["release"]}` (vide l'ensemble).
  L'API Wazuh ne sait pas limiter un compte à un script : les autres scripts
  fournis par le paquet sont **retirés des agents** (seuls `lab-block`, les
  scripts de redémarrage et, si le lot 3.4 est activé, `firewall-drop`
  restent), pour qu'un compte soc-responder volé ne puisse rien d'autre.
  Le script refuse lui-même toute adresse de `socmgmt` ou `admin`
  (défense en profondeur). Utilisateur d'API dédié : **`soc-responder`**
  (mot de passe `wazuh_api_responder_password`), droits limités à la lecture
  des agents et à `active-response:command`.

### 16.2 Cas de test Wazuh

`detections/tests/wazuh/cases/*.yml` : liste de cas
`{name, log, location (défaut « stdin »), log_format (défaut « syslog »),
expected_rule}` ; `run.sh` les passe tous à `wazuh-logtest`. Le lot 9 ajoute
`deception.yml` (journaux JSON de Cowrie, `log_format: json`).

### 16.3 Charge utile de démonstration et indicateurs de campagne

- Outil « déposé » par la technique T1105 : `purple/payloads/lab-implant.sh`
  (script inoffensif, écrit par le lot 8). Le lot 9 calcule son SHA-256 au
  provisionnement pour l'événement MISP de la campagne.
- Domaine de commande et contrôle fictif de la campagne : `c2.lab-campaign.example`
  (TLD réservé, jamais résolu hors du laboratoire) ; IP attaquante
  `192.168.10.10`.

### 16.4 SSH de la cible

Le rôle `common` désactive l'authentification SSH par mot de passe partout
(`common_sshd_password_authentication: false`). Seule la cible la réactive,
dans `ansible/inventory/host_vars/target.yml`, pour les scénarios S2 (Hydra)
et S4 (compte compromis). `PermitRootLogin no` reste appliqué partout.
