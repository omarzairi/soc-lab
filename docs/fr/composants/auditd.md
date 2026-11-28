# auditd — audit du noyau (lot 3, au service de Wazuh)

## Pourquoi

Un journal applicatif ne dit pas **qui a lu `/etc/shadow`** ni **quel programme
a posé un bit setuid**. Le sous-système d'audit du noyau Linux, si : il
enregistre les appels système choisis avec le programme, l'utilisateur réel
(`auid`, conservé même après `sudo`) et les fichiers concernés. L'agent Wazuh lit
`/var/log/audit/audit.log` (format `audit`) et les règles 100105 à 100112
transforment chaque **clé** en alerte.

## Règles (`ansible/roles/auditd/templates/50-lab.rules.j2`)

| Clé | Ce qui est enregistré | Règle Wazuh | ATT&CK |
|---|---|---|---|
| `identity` | écriture de `passwd`, `group`, `gshadow`, `sudoers` | (contexte) | T1136, T1098 |
| `shadow_access` | lecture/écriture de `/etc/shadow` | 100108 | T1003.008 |
| `cron_persist` | écriture des tables cron | 100106 | T1053.003 |
| `ssh_keys` | écriture des dossiers `.ssh` | 100107 | T1098.004 |
| `setuid` | `chmod`/`fchmodat` avec un mode contenant setuid/setgid (`a1&06000`) | 100109 | T1548.001 |
| `log_tamper` | troncature, suppression, renommage dans `/var/log` (hors logrotate) | 100110 | T1070.002 |
| `webroot_write` | écriture dans `/var/www` | (trace, complète la FIM) | T1505.003 |
| `exec_tools` | exécution de wget, curl, nc, ncat, socat | 100112 | T1105 |
| `reverse_shell` | `connect()` IPv4 (`a2=16`) émis par bash ou dash | 100111 | T1059.004 |
| `honeytoken` | lecture des jetons pièges (rôle `honeytokens`) | 100105 | T1552.001 |

Points d'explication :

- **64 et 32 bits** : les règles d'appels système existent pour `arch=b64` et
  `arch=b32`, sinon un programme 32 bits échapperait à l'audit.
- **Pas de règle sur la ligne de commande** du shell inversé : auditd encode en
  hexadécimal tout argument contenant une espace ; on détecte donc le
  *comportement* (un shell qui ouvre une connexion réseau), plus robuste.
- **Limite de `log_tamper`** : la règle voit `truncate(2)` (par chemin) et
  l'ouverture avec `O_TRUNC` (redirection `: > fichier`, `tee` sans `-a`).
  La commande GNU `truncate -s 0`, elle, ouvre le fichier sans `O_TRUNC` puis
  appelle `ftruncate(2)` sur le descripteur, sans chemin à filtrer : elle
  échappe à l'audit. Le scénario X6 vide donc son journal par une redirection.
- **Faux positifs maîtrisés** : logrotate est exclu de `log_tamper`, le module
  d'intégrité de Wazuh est exclu des jetons pièges, et les lecteurs légitimes de
  `/etc/shadow` sont écartés par la règle Wazuh 100108.
- Les règles ne visent que des programmes **présents** sur la machine : une
  règle sur un exécutable absent empêcherait le chargement de toutes les autres.

## Vérifier

```bash
sudo auditctl -l | grep -c ' -k '        # règles chargées
sudo ausearch -k shadow_access -ts recent  # derniers accès à /etc/shadow
```
