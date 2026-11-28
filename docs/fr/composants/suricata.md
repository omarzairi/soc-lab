# Suricata : NIDS à signatures de la sonde (lot 2.1 à 2.3)

## 1. Rôle dans le SOC

Suricata examine **chaque paquet** copié du réseau surveillé (192.168.10.0/24)
vers la carte d'écoute `capture0` de la sonde et le compare à des **signatures**
(règles). Quand une règle correspond, il écrit une **alerte** ; il journalise
aussi les métadonnées des protocoles (HTTP, DNS, TLS, SSH, fichiers, flux).
Tout part dans `/var/log/suricata/eve.json`, lu par Splunk UF (index
`nids_suricata`, sourcetype `suricata:eve`).

```
Kali ──► cible            (réseau surveillé, LAN segment)
   └── copie (promiscuité) ──► capture0 ──► Suricata ──► eve.json ──► Splunk UF ──► Splunk
```

| Élément | Où |
|---|---|
| Rôle Ansible | `ansible/roles/suricata/` (lancé par `ansible/playbooks/nids.yml`) |
| Règles du laboratoire | `detections/suricata/local.rules` (SID 1000001 à 1000012) |
| Correspondance ATT&CK | `detections/attack/suricata.csv` |
| Tests | `detections/tests/suricata/run.sh`, `tests/nids/` (pytest) |
| Vérification sur la VM | `lab run verify/nids.yml` |

## 2. Installation (fichier `tasks/install.yml`)

| Choix | Justification |
|---|---|
| PPA officiel `ppa:oisf/suricata-8.0` (`config/versions.yml`) | Ubuntu 24.04 ne fournit que Suricata 7.0.3. Le PPA « de branche » ne publie que des 8.0.x : jamais de saut surprise vers la 9.0. |
| Clé téléchargée puis **empreinte vérifiée** (`121504AD…F205C960`, lue dans l'API Launchpad) | Un dépôt APT donne le droit d'installer du code root : on refuse une clé inattendue. |
| Fichier `.sources` (deb822) avec `Signed-By` | La clé ne vaut que pour ce dépôt (au lieu d'une confiance globale `apt-key`, obsolète). |
| Version vérifiée (`assert` sur `8.0.`) puis `hold` | Si le PPA était inaccessible, APT installerait la 7.0 d'Ubuntu : le rôle échoue au lieu de déployer la mauvaise version. Le `hold` empêche une mise à jour involontaire. |
| Pas de version exacte (`suricata_package_version` vide) | Un PPA ne garde que la dernière version : épingler `1:8.0.8-0ubuntu0` casserait l'installation à la sortie de la 8.0.9. |

Le paquet fournit `suricata`, `suricata-update`, `suricatasc`, l'unité
`suricata.service` (`--af-packet`, utilisateur `suricata`, `ExecReload` =
`SIGUSR2` = rechargement des règles) et les règles d'événements dans
`/usr/share/suricata/rules`.

## 3. Configuration (`templates/suricata.yaml.j2`)

**Choix : un fichier complet, commenté, plutôt qu'un petit fichier `include`.**
Suricata fusionne les listes YAML élément par élément (par position, vérifié
dans `conf-yaml-loader.c`) : surcharger `af-packet` ou `outputs`, qui sont des
listes, modifierait le mauvais élément ou laisserait actives les sorties du
paquet. Le fichier complet rend visible tout ce qui est actif ; les options
absentes gardent la valeur par défaut compilée dans Suricata.

| Réglage | Valeur | Pourquoi |
|---|---|---|
| `HOME_NET` | `[192.168.10.0/24]` | Réseau protégé exigé par le cahier (lot 2.1) ; les règles `-> $HOME_NET` visent la cible. |
| Autres groupes (`HTTP_SERVERS`…, `*_PORTS`) | valeurs OISF | Cités par les règles ET Open : un groupe absent empêche leur chargement. |
| `af-packet` sur `capture0`, `cluster_flow` | | Capture noyau sans copie ; tous les paquets d'un flux au même fil (réassemblage correct). |
| `checksum-checks: no`, `capture.checksum-validation: none`, `stream.checksum-validation: no` | | Le trafic copié entre VM porte souvent des sommes de contrôle non calculées (déchargement vers la carte virtuelle de l'émetteur) : les vérifier ferait ignorer des sessions valides. |
| `capture.disable-offloading: true` | | Suricata coupe aussi GRO/LRO pendant qu'il tourne (en plus de `lab-capture-offload.service`, lot 2.1 « offloading »). |
| `eve-log` : `alert`, `anomaly`, `http`, `dns`, `tls`, `files` (fileinfo + SHA-256), `ssh`, `flow`, `stats` | | Alertes **et** métadonnées : on peut chercher après coup même sans alerte. Le SHA-256 des fichiers est comparable aux IOC MISP (lot 9). |
| `alert.metadata.rule.metadata: true` | | Les métadonnées MITRE des règles arrivent dans `alert.metadata.mitre_technique_id` (contrat § 8.3). |
| `community-id: true`, graine 0 | | Même identifiant de flux que Zeek (`community_id`) : pivot entre les deux outils dans Splunk. |
| `filemode: 640` + dossier `2750 suricata:adm` (setgid) | | Le moteur écrit (utilisateur `suricata`), le groupe `adm` lit (Splunk UF via `splunk_uf_extra_groups`), personne d'autre. |
| `stats.interval: 60` | | Le défaut (8 s) ferait plus de 10 000 événements par jour dans Splunk (licence d'essai : 500 Mo/jour). |
| `unix-command: yes` | | `suricatasc` : arrêt propre, `reload-rules` (suricata-update, export MISP), `ruleset-stats` (vérification). |
| `host-mode: sniffer-only` | | Sonde passive : jamais de paquet `reject` émis. |
| `detect.sgh-mpm-caching` | `/var/lib/suricata/cache/sgh` | Les automates Hyperscan compilés sont réutilisés : redémarrage rapide. |
| `rule-files` | `suricata.rules`, `local.rules`, `misp.rules` | ET Open (géré par suricata-update), nos règles, les IOC MISP (toujours présent, vide par défaut). |
| `threshold-file` | `/etc/suricata/threshold.config` | Suppressions de faux positifs (`suricata_suppressions`). |

**Validation avant usage** : chaque fichier est installé avec
`validate: suricata -T …` ; `-T` rend toute erreur fatale (option
`engine.init-failure-fatal`). Le test de `suricata.yaml` charge seulement
`local.rules` (`-S`) : il reste rapide et ne double pas la mémoire d'une sonde
qui tourne déjà. ET Open est testé par suricata-update lui-même.

Autres fichiers : `/etc/tmpfiles.d/suricata.conf` recrée `/run/suricata` au
démarrage (sinon Suricata, qui ne tourne plus en root quand il crée son
socket, refuserait de démarrer après un redémarrage de la VM) ;
`/etc/logrotate.d/suricata` (quotidien, `create 0640 suricata adm`, `SIGHUP`
pour rouvrir les fichiers) ; `suricata.service.d/lab.conf` (démarrage après
`lab-capture-offload.service`).

## 4. Règles ET Open (lot 2.2)

- Au provisionnement (NAT actif), `suricata-update --no-reload` télécharge ET
  Open pour la version installée, y fusionne les règles d'événements du paquet,
  applique `disable.conf`, **teste** le résultat (`suricata -T`) et écrit
  `/var/lib/suricata/rules/suricata.rules`. `local.rules` et `misp.rules` ne
  passent pas par suricata-update.
- Ensuite, `lab-suricata-update.timer` (quotidien) lance le service seulement
  si une route par défaut existe (`ExecCondition`) : après `lab isolate`, il
  est ignoré sans erreur ni tentative de sortie. Si les règles changent,
  `reload-command: suricatasc -c reload-rules` les recharge à chaud.

## 5. Règles du laboratoire (lot 2.3)

Chaque règle est précédée, dans `local.rules`, d'un bloc qui explique sa
logique, ses faux positifs et le réglage. Résumé :

| SID | Détection | Logique | Anti-bruit | ATT&CK |
|---|---|---|---|---|
| 1000001 | Scan de ports SYN (S1) | ≥ 30 SYN seuls en 10 s d'une source, vers des ports **autres que 22/80/443** | `type both` : 1 alerte/10 s | T1046 |
| 1000002 | Injection SQL dans l'URI (S3) | PCRE sur `http.uri` + `url_decode` : UNION SELECT, `' OR 'x'='x`, `AND 1=1`, SLEEP/BENCHMARK, fonctions d'erreur MySQL, information_schema, ORDER BY n-- | 1 alerte/30 s/source | T1190 |
| 1000003 | Injection SQL dans le corps POST | même PCRE sur `http.request_body` décodé | 1 alerte/30 s/source | T1190 |
| 1000004 | sqlmap (User-Agent) | `sqlmap/` dans `http.user_agent` ; priorité 2 (falsifiable) | 1/min | T1190 |
| 1000005 | Nikto | `Nikto` **ou** la chaîne Chrome 74 fixe de Nikto 2.5 | 1/min | T1595.002 |
| 1000006 | Hydra contre HTTP | `(Hydra` dans le User-Agent | 1/min | T1110 |
| 1000007 | Brute force SSH (S2) | ≥ 5 SYN vers 22 en 60 s d'une source (SSH chiffré : on mesure le débit) | 1 alerte/60 s | T1110.001 |
| 1000008 | Inondation SYN (S5) | ≥ 50 SYN **sans option TCP** (octet 12 de `tcp.hdr` = 0x50) vers une même cible en 10 s | 1 alerte/10 s | T1498.001 |
| 1000009 | Jeton piège | `AKIALABHONEYTKN00001` dans n'importe quel flux TCP | 1/min | T1552.001 |
| 1000010 | Shell inversé | session établie avec données vers le port 4444 | 1/5 min | T1059.004 |
| 1000011 | Transfert d'outil | URI en `.sh` **et** User-Agent `curl/`/`Wget/` | — | T1105 |
| 1000012 | Rafale de 404 | ≥ 30 réponses 404 vers un même client en 10 s (scanner, indépendant du User-Agent) | 1 alerte/10 s | T1595.003 |

Points à savoir expliquer :

- **Pourquoi exclure 22/80/443 du scan ?** Un navigateur ou Hydra ouvrent vite
  beaucoup de connexions vers ces ports ; un scan touche surtout des ports
  fermés. Le scan reste détecté, la navigation ne déclenche rien.
- **Pourquoi « SYN sans option » pour l'inondation ?** Compter tous les SYN
  ferait sonner la règle pendant un scan nmap ou sqlmap (une connexion par
  requête). Les vrais systèmes et nmap ajoutent toujours l'option MSS ; hping3
  forge des SYN de 20 octets d'en-tête. Le seuil peut donc être bas sans faux
  positif.
- **Pourquoi `url_decode` ?** Les formulaires sont encodés (`%27`, `+`) et
  Suricata ne décode pas le corps : sans transformation, `' OR '1'='1`
  n'apparaîtrait jamais en clair.
- **Nikto 2.5** n'écrit plus « Nikto » dans son User-Agent par défaut, mais une
  chaîne Chrome 74 fixe : la règle accepte les deux formes et 1000012 détecte
  le comportement si le User-Agent est personnalisé.

Les SID 1000013 à 1000019 restent libres (contrat § 9.1).

## 6. Vérification

| Commande | Résultat attendu |
|---|---|
| `lab run verify/nids.yml` | toutes les assertions vertes (services, `-T`, > 20 000 règles, droits, requête de Kali vue dans eve.json) |
| `sudo suricatasc -c ruleset-stats` | `rules_loaded` ≈ 50 000, `rules_failed` 0 |
| `sudo tail -f /var/log/suricata/fast.log` pendant `nmap -sS 192.168.10.20` | ligne `SOCLAB Scan de ports SYN` |
| `sudo jq 'select(.event_type=="alert") \| .alert.signature' /var/log/suricata/eve.json` | signatures des alertes |
| `systemctl list-timers lab-suricata-update.timer` | prochaine mise à jour |
| `detections/tests/suricata/run.sh` (CI) | `Toutes les détections attendues.` |

## 7. Dépannage

| Symptôme | Cause probable | Action |
|---|---|---|
| `suricata.service` en échec après redémarrage de la VM | `/run/suricata` absent | `systemd-tmpfiles --create /etc/tmpfiles.d/suricata.conf` ; relancer le rôle |
| Aucune alerte, eve.json sans `http` | la sonde ne voit pas le trafic | `lab run verify/mirroring.yml` ; `sudo suricatasc -c "iface-stat capture0"` (`pkts` doit augmenter) |
| `rules_loaded` faible | ET Open absent (pas de NAT au provisionnement) | `lab connect` puis `sudo systemctl start lab-suricata-update` |
| Splunk ne reçoit pas eve.json | droits | `ls -l /var/log/suricata` : dossier `suricata adm 2750`, eve.json `0640` groupe `adm` ; `id splunkfwd` doit lister `adm` |
| Pertes de paquets (`capture.kernel_drops` dans les stats) | sonde sous-dimensionnée | profil `standard`/`full`, ou `suricata_detect_profile: low` |
| Mémoire saturée pendant suricata-update | le test `-T` charge ET Open une seconde fois | `suricata_update_test: false` |

## 8. Questions probables du jury

- *Différence entre Suricata et Zeek ?* Voir `zeek.md`, § 6.
- *Comment savez-vous que vos règles fonctionnent ?* Des pcaps déterministes
  rejouent chaque comportement ; la CI vérifie que chaque SID attendu sort, et
  qu'aucun ne sort sur la navigation normale (faux positifs).
- *Que se passe-t-il si une règle est fausse ?* `suricata -T` échoue : Ansible
  refuse le fichier, la sonde continue avec l'ancien.
- *Pourquoi l'IDS ne bloque-t-il pas ?* Sonde passive (copie du trafic) : elle
  ne peut pas bloquer ; le blocage relève du lot 7 (Wazuh/nftables).
- *Comment réduire un faux positif ?* Suppression ciblée par SID et adresse
  (`suricata_suppressions` → `threshold.config`) ou désactivation d'une règle
  ET (`suricata_update_disabled_rules`), tracées dans Git.

## 9. À vérifier sur le PC de test

- Le moteur démarre bien sur `capture0` avec `checksum-checks: no` et voit le
  trafic Kali ↔ cible (`iface-stat`).
- `rules_loaded` réel d'ET Open 8.0.8 (seuil de vérification : 20 000).
- Mémoire de la sonde `lite` (2 Go) avec Suricata + ET Open + Zeek + UF :
  surveiller `free -m` pendant `suricata-update` (test `-T`) et un
  rechargement de règles ; sinon `suricata_update_test: false` ou profil
  `standard`.
- Le User-Agent réel de `nikto` sur Kali (`/etc/nikto.conf`, clé `USERAGENT`)
  et celui de Hydra (`http-post-form`) : adapter 1000005/1000006 si Kali les
  a modifiés.
- Le seuil de 1000007 (5 SYN/60 s) avec la vraie liste de mots de passe de S2,
  et celui de 1000008 avec le débit réel choisi pour hping3 (S5).
- `systemctl kill --kill-whom=main` dans le `postrotate` de logrotate
  (systemd 255) : `sudo logrotate -f /etc/logrotate.d/suricata` puis vérifier
  que eve.json continue d'être écrit.
- Rechargement à chaud après l'export MISP (`suricatasc -c reload-rules`).
