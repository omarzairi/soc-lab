# Zeek : analyse des métadonnées réseau de la sonde (lots 2.4 et 2.5)

## 1. Rôle dans le SOC

Zeek écoute la même copie du trafic que Suricata (`capture0`), mais ne cherche
pas des signatures : il **reconstitue chaque connexion et chaque protocole**
et en écrit un compte rendu structuré, un journal par protocole (`conn.log`,
`dns.log`, `http.log`, `ssh.log`, `ssl.log`, `files.log`…). Un langage de
script permet d'y ajouter des détections : elles produisent des **notices**
(`notice.log`). Les journaux sont en JSON et partent vers Splunk (index
`nids_zeek`, sourcetype `zeek:<journal>`, contrat § 8.2).

| Élément | Où |
|---|---|
| Rôle Ansible | `ansible/roles/zeek/` (lancé par `ansible/playbooks/nids.yml`) |
| Scripts du laboratoire | `detections/zeek/site/` → `/opt/zeek/share/zeek/site/lab/` |
| Correspondance ATT&CK | `detections/attack/zeek.csv` |
| Tests | `detections/tests/zeek/run.sh`, `tests/nids/` (pytest) |
| Vérification sur la VM | `lab run verify/nids.yml` |

## 2. Installation (`tasks/install.yml`)

| Choix | Justification |
|---|---|
| Binaires officiels du projet openSUSE Build Service `security:zeek` (`xUbuntu_24.04`), **installés depuis le magasin d'artefacts** | Méthode recommandée par le projet Zeek (Ubuntu ne fournit pas Zeek 8). Les 10 paquets 8.0.12 sont épinglés par leur SHA-256 dans `config/artifacts.tsv` (`lab store fetch` les télécharge ; OBS ne garde que la dernière version, d'où la copie du magasin par `lab store export` / `import`), copiés par le contrôleur et revérifiés sur la sonde. |
| Paquet **`zeek-8.0`** (`config/versions.yml`), pas `zeek-lts` | `zeek-lts` est passé à la 9.0 (sortie le 2026-10-26) sans prévenir ; la 8.0 (8.0.12) est la LTS précédente, mûre. |
| Dépôt OBS **non déclaré** sur la sonde (retiré s'il l'avait été) | La clé de signature du dépôt (`F9FA0223…6DD785CA`) expirait le 2026-12-02 : un dépôt à clé expirée fait échouer tout `apt update` de la sonde. Les sommes épinglées ont été relevées le 2026-11-28 dans l'index `Packages`, lui-même vérifié par la signature de `Release`. |
| `assert` sur la version 8.0 puis `hold` de `zeek-8.0`, `zeek-8.0-core`, `zeekctl-8.0` | Pas de mise à jour involontaire. |

Tout est installé sous `/opt/zeek` (`bin/zeek`, `bin/zeekctl`, `etc/`,
`share/zeek/`, `logs/`, `spool/`). `/etc/profile.d/zeek.sh` ajoute
`/opt/zeek/bin` au PATH des sessions interactives.

## 3. Configuration

| Fichier | Contenu et justification |
|---|---|
| `etc/node.cfg` | Un nœud `standalone` sur `capture0` : un seul processus. Un cluster (manager, proxy, workers) ne servirait qu'à consommer de la mémoire pour le trafic du laboratoire. |
| `etc/networks.cfg` | `192.168.10.0/24` = réseau local (`Site::local_nets`) : sens des connexions, inventaire `known_hosts`/`known_services`. |
| `etc/zeekctl.cfg` | Rotation **horaire** faite par Zeek (`LogRotationInterval = 3600`), archives compressées gardées 7 jours (`LogExpireInterval = 7 day`) ; courriel désactivé (`SendMail` vide) ; serveur de métriques coupé (`MetricsPort = 0`, un port en écoute de moins). |
| `share/zeek/site/local.zeek` | Base : le `local.zeek` livré avec Zeek 8.0. Ajouts : `policy/tuning/json-logs` (JSON, lot 2.4), `ignore_checksums = T` (trafic copié entre VM, sommes non calculées), Community ID dans `conn.log` et `notice.log` (même identifiant que Suricata), `@load lab`. Retraits : `detect-MHR` (requêtes DNS vers Internet), `geo-data` (pas de base GeoIP), courriel, télémétrie. |
| `share/zeek/site/lab/` | Copie de `detections/zeek/site/` (module `SOCLab`, § 4). |
| `share/zeek/site/lab/intel/misp.intel` | Créé avec l'en-tête seul s'il est absent, puis réécrit par l'export MISP (lot 9) ; jamais écrasé par Ansible. |

**Service.** Zeek n'a pas d'unité systemd : `zeek.service` (`Type=oneshot`,
`RemainAfterExit=yes`) lance `zeekctl deploy` (vérifie, installe, démarre) et
`zeekctl stop` à l'arrêt ; il démarre après `lab-capture-offload.service`.
`/etc/cron.d/zeekctl` lance `zeekctl cron` toutes les 5 minutes (méthode
documentée par Zeek) : relance d'un nœud planté, suppression des archives
expirées, contrôle du disque. Un minuteur systemd ne convient pas : à la fin
de sa tâche, systemd tuerait le Zeek qu'il viendrait de relancer.

**Validation avant redémarrage.** Toute modification notifie
`zeek configuration changed` : `zeekctl check` (analyse de tous les scripts)
s'exécute d'abord ; s'il échoue, le play s'arrête et le Zeek en marche n'est
pas redémarré avec une configuration cassée.

**Droits.** Zeek tourne en root (zeekctl). `logs/` et `spool/` passent de
2770 à **2750** `root:zeek` : le groupe `zeek` (dont `splunkfwd`, via
`splunk_uf_extra_groups`) lit, sans pouvoir écrire.

## 4. Personnalisations (lot 2.5) : module `SOCLab`

| Script | Notice | Logique | ATT&CK |
|---|---|---|---|
| `port-scan.zeek` | `SOCLab::Port_Scan` | SumStats, réducteur `UNIQUE` : nombre de **ports TCP distincts** contactés par une source sur une cible ; notice dès 25 en 2 minutes (`threshold_crossed`, sans attendre la fin de la fenêtre). Observation sur `new_connection` (premier paquet). | T1046 |
| `ssh-bruteforce.zeek` | `SOCLab::SSH_Bruteforce` | SumStats `SUM` des **sessions SSH** (bannière client, événement `ssh_client_version`) d'une source vers une cible : ≥ 5 en 2 minutes. Protocolaire : fonctionne sur un port SSH non standard. | T1110.001 |
| `ssh-bruteforce.zeek` | `SSH::Password_Guessing` (fournie par Zeek) | Seuil `SSH::password_guesses_limit` abaissé de 30 à **10** échecs déduits (heuristique sur la taille des paquets chiffrés). | T1110.001 |
| `http-attacks.zeek` | `SOCLab::HTTP_Attack_Tool` | En-tête `User-Agent` d'un outil : sqlmap, Nikto (dont la chaîne Chrome 74 de Nikto 2.5), Hydra, moteur NSE de nmap. Champ `sub` = User-Agent complet. | T1190 (+ reconnaissance) |
| `http-attacks.zeek` | `SOCLab::SQL_Injection` | Mêmes familles de motifs que la règle Suricata 1000002, sur l'URI décodée (`http_request`) et sur le corps POST (`http_entity_data`, décodé par `unescape_URI`, `+` → espace). | T1190 |
| `intel.zeek` | `intel.log` (+ `Intel::Notice` si `meta.do_notice`) | Framework Intel : `Intel::read_files` lit `misp.intel` en mode REREAD (rechargé à chaque modification) ; `frameworks/intel/seen` cherche les indicateurs dans les connexions, DNS, HTTP, TLS, fichiers. | selon l'IOC |

Chaque notice porte un `identifier` (attaquant/cible) et
`$suppress_for = 5 min` : un scan ou un sqlmap donne **une** notice par couple
toutes les 5 minutes, pas des milliers. Les seuils sont des constantes
`&redef` : modifiables sans toucher au code. Les motifs sont écrits insensibles
à la casse lettre par lettre (`[sS][qQ]…`), forme acceptée par toutes les
versions de Zeek (même choix que les scripts fournis par Zeek).

API vérifiées sur les scripts de Zeek 8.0.11 : `SumStats::create` avec
`$threshold_val(…) = { … }`, `NOTICE(Notice::Info(…))`, `http_header` à
4 arguments, `http_entity_data`, `ssh_client_version`, `Intel::read_files`.
Zeek 8 a rendu obsolète `protocols/http/detect-sqli` : `local.zeek` charge son
remplaçant `detect-sql-injection`.

## 5. Les journaux à connaître (lot 2.4)

| Journal | Une ligne = | Champs utiles |
|---|---|---|
| `conn.log` | une connexion terminée | `id.orig_h`, `id.resp_h`, `id.resp_p`, `proto`, `service`, `duration`, `orig_bytes`, `conn_state` (`S0` = SYN sans réponse, `REJ` = refusé : typiques d'un scan), `history`, `community_id` |
| `dns.log` | une requête/réponse DNS | `query`, `qtype_name`, `answers`, `rcode_name` |
| `http.log` | une requête HTTP | `method`, `host`, `uri`, `user_agent`, `status_code`, `resp_mime_types` |
| `ssh.log` | une session SSH | `client`, `server` (bannières), `auth_success`, `auth_attempts` (déduits) |
| `notice.log` | une détection | `note`, `msg`, `sub`, `src`, `dst`, `uid` |

Exemple pendant S1 : `jq -c 'select(.conn_state=="REJ") | [.id.resp_p]'
/opt/zeek/logs/current/conn.log` montre les ports fermés sondés par nmap.

## 6. Zeek ou Suricata ? (cahier, lot 2.5)

| | Suricata | Zeek |
|---|---|---|
| Principe | **Signatures** : chaque paquet/flux comparé à des règles | **Métadonnées** : compte rendu de chaque connexion et transaction, détections écrites en script |
| Sortie principale | Alerte quand une règle correspond (+ métadonnées eve.json) | Journaux par protocole, alerte (notice) seulement si un script le décide |
| Force | Connaissance collective (ET Open, ~50 000 règles), motifs précis dans le contenu, vitesse (Hyperscan) | Contexte et historique : qui a parlé à qui, combien, quel logiciel ; détections **comportementales** à état (compter des ports distincts, des sessions) |
| Faiblesse | Ne voit que ce qu'une règle décrit ; une règle ne compte que des paquets (seuils simples) | Peu de détections livrées ; demande d'écrire du code |
| Exemple du laboratoire | 1000001 compte des **paquets SYN** | `SOCLab::Port_Scan` compte des **ports distincts** : 200 connexions vers le port 80 ne sont pas un scan pour Zeek |
| Usage SOC | **Détecter** (déclencher l'alerte) | **Enquêter** (reconstituer ce qui s'est passé autour de l'alerte, même sans alerte) |

Les deux sont complémentaires : l'alerte Suricata dit *quoi*, les journaux Zeek
disent *tout le reste* (durée, volumes, autres connexions de l'attaquant). Le
Community ID (même valeur dans `eve.json` et `conn.log`) relie les deux dans
Splunk.

## 7. Vérification

| Commande | Résultat attendu |
|---|---|
| `lab run verify/nids.yml` | Zeek en marche, droits corrects, requête marquée de Kali dans `http.log`, `conn.log` en JSON |
| `sudo /opt/zeek/bin/zeekctl status` | `zeek standalone localhost running …` |
| `sudo /opt/zeek/bin/zeekctl check` | `zeek scripts are ok.` |
| `sudo jq -c '{note, msg, src, dst}' /opt/zeek/logs/current/notice.log` pendant S1 | `SOCLab::Port_Scan` |
| `sudo grep site/lab /opt/zeek/logs/current/loaded_scripts.log` | les scripts SOCLab sont chargés |
| `detections/tests/zeek/run.sh` (CI) | `Toutes les détections attendues.` |

## 8. Dépannage

| Symptôme | Cause probable | Action |
|---|---|---|
| `zeekctl status` : `crashed` | erreur de script, interface absente | `sudo /opt/zeek/bin/zeekctl diag` ; `ip link show capture0` |
| Journaux vides ou seulement `weird.log` | trafic non dupliqué, ou sommes de contrôle | `verify/mirroring.yml` ; vérifier `ignore_checksums` dans `local.zeek` |
| Pas de `notice.log` | aucune détection (normal) ou scripts non chargés | `loaded_scripts.log` doit lister `site/lab/*.zeek` |
| Splunk ne reçoit pas les journaux Zeek | droits | `ls -ld /opt/zeek/logs /opt/zeek/spool` : `2750 root zeek` ; `id splunkfwd` doit lister `zeek` |
| `intel.log` jamais écrit | aucun indicateur, ou en-tête invalide | `head -1 …/intel/misp.intel` : `#fields` + tabulations ; `reporter.log` |
| « Paquets Zeek absents du magasin » | magasin incomplet | `lab store fetch` sur l'hôte, puis `lab provision --tags nids` |
| `apt update` : `EXPKEYSIG` sur le dépôt Zeek | sonde provisionnée par une ancienne version du rôle | relancer le rôle : il retire le dépôt OBS |

## 9. Questions probables du jury

- *Pourquoi Zeek 8.0 et pas 9.0 ?* La 9.0 avait un mois ; la 8.0 est la LTS
  précédente, corrigée jusqu'en 8.0.11. Le paquet `zeek-lts` a changé de
  branche sans prévenir : on épingle `zeek-8.0`.
- *Comment Zeek sait-il qu'un mot de passe SSH a échoué, alors que SSH est
  chiffré ?* Il le **déduit** de la taille et du nombre de paquets après
  l'échange de clés (heuristique) ; d'où notre détection complémentaire par
  nombre de sessions, et Wazuh qui lit le vrai journal `auth.log`.
- *Pourquoi le JSON ?* Splunk l'analyse sans expression régulière
  (`INDEXED_EXTRACTIONS = json`) et chaque champ garde son nom Zeek.
- *Que fait SumStats ?* Il agrège des observations (somme, valeurs uniques…)
  par clé et par fenêtre de temps, et appelle une fonction dès qu'un seuil est
  franchi : c'est la base des détections comportementales.

## 10. À vérifier sur le PC de test

- `zeekctl deploy` via `zeek.service` au démarrage de la VM (ordre après
  `lab-capture-offload.service`), et relance par `zeekctl cron` après un
  `kill -9` du processus Zeek.
- Les notices pendant les vrais scénarios : `SOCLab::Port_Scan` (S1),
  `SOCLab::SSH_Bruteforce` et `SSH::Password_Guessing` (S2, Hydra avec la
  vraie liste), `SOCLab::HTTP_Attack_Tool` et `SOCLab::SQL_Injection` (S3).
- La rotation horaire : `logs/current/` repart à zéro, Splunk UF continue de
  lire (pas de trou dans l'index `nids_zeek`).
- La mémoire de Zeek sur la sonde `lite` (`zeekctl top`).
- La relecture automatique de `misp.intel` après un export MISP (lot 9) : une
  ligne `Intel` dans `reporter.log` puis des correspondances dans `intel.log`.
- Pourquoi Zeek vient du magasin et non du dépôt OBS : la clé de signature
  du dépôt expirait le 2026-12-02 ; les paquets épinglés rendent l'installation
  reproductible et indépendante de cette clé.
