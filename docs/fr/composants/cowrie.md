# Cowrie — leurre SSH/Telnet (lot 9)

`decoy` (192.168.10.30) se présente comme **backup01**, un serveur de
sauvegarde. Aucun utilisateur légitime ne s'y connecte : **toute interaction
est une alerte** (index `deception`, règles Wazuh 100120 à 100122, alerte
SOC-ALR-09, playbook soc-responder `honeypot`).

- **Cowrie 3.1.8** en conteneur officiel, en réseau hôte sur 2222 (SSH) et
  2223 (Telnet) ; nftables redirige `192.168.10.30:22/23` vers ces ports
  (`group_vars/decoys.yml`). Le vrai sshd de la VM reste joignable seulement
  par l'administration.
- Bannière d'un OpenSSH d'Ubuntu, nom d'hôte `backup01`.
- Seul le compte de l'appât est accepté : `backup` / `Backup2026!` (trouvé dans
  le faux `.env` de la cible, voir [jetons-pieges.md](jetons-pieges.md)) ;
  root est refusé.
- Journal JSON `/var/log/cowrie/cowrie.json` lu par le forwarder Splunk ET par
  l'agent Wazuh.

À vérifier sur le PC de test : étiquette exacte de l'image `cowrie/cowrie`,
UID de l'utilisateur du conteneur (propriétaire du journal), noms des
variables `COWRIE_*`.
