# Jetons pièges (lot 9, déception)

## Principe

Un jeton piège est une **fausse donnée précieuse** que personne n'a de raison
légitime de toucher. Le premier accès est donc une alerte quasi certaine, avec
presque aucun faux positif, ce qui en fait l'une des détections les plus
fiables d'un SOC.

## Jetons posés sur la cible (`ansible/roles/honeytokens`)

| Fichier | Contenu | Comment l'attaquant le trouve |
|---|---|---|
| `/var/www/html/backup/.env` | faux identifiants de base de données vers `backup01` + fausse clé cloud | servi par Apache : Nikto le découvre, un attaquant le télécharge après S3 |
| `/home/webadmin/.aws/credentials` | fausse clé d'accès cloud | après la compromission du compte webadmin (S4) |
| `/opt/deploy/id_rsa_deploy` | clé SSH de « déploiement » (réelle mais n'ouvrant rien) | exploration du système |

Les valeurs viennent de `soc_honeytokens` (`group_vars/all/soc.yml`), partagées
avec Suricata et le leurre.

## Trois détections indépendantes

1. **Hôte** : auditd enregistre toute lecture (clé `honeytoken`) → règle Wazuh
   **100105**, niveau 13 (le module d'intégrité de Wazuh est exclu).
2. **Réseau** : si la fausse clé `AKIALABHONEYTKN00001` traverse le réseau
   (téléchargement du `.env`), Suricata la reconnaît (**SID 1000009**).
3. **Fil d'Ariane** : les identifiants mènent au leurre `backup01`
   (192.168.10.30). Cowrie accepte `backup` / `Backup2026!` et enregistre tout ce
   que fait l'attaquant (règles 100120 à 100122, index `deception`).

La chaîne complète **exploitation web → vol d'identifiants → mouvement latéral
vers le leurre** est un scénario du lanceur purple (T1552.001 puis T1021.004).
