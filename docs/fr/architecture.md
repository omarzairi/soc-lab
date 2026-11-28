# Architecture du laboratoire

Schéma, plan d'adressage et rôle de chaque VM : voir le [README](../../README.md#architecture).
Matrice complète des flux autorisés (générée) : [flux.md](flux.md).

## Trois réseaux, et pourquoi

| Réseau | Sous-réseau | Rôle | Accès de l'hôte |
|---|---|---|---|
| surveillé | 192.168.10.0/24 | attaquant, cible, leurre ; écouté par la sonde | **aucun** (segment isolé) |
| gestion SOC | 192.168.20.0/24 | collecte, SIEM, tableaux de bord | oui : l'hôte .1 est l'analyste |
| administration | 192.168.99.0/24 | Ansible (SSH) et heure (NTP) depuis le contrôleur | oui : l'hôte .1 pilote le contrôleur |
| NAT | (hyperviseur) | téléchargements au provisionnement **seulement** | coupé avant toute attaque |

Le réseau d'administration est un ajout au cahier, justifié : il garde la main
sur les VMs **après la coupure du NAT**, sans placer Kali sur le réseau du SOC.
Il est filtré : SSH uniquement depuis le contrôleur, NTP uniquement vers lui.

## Principes

- **Une seule source de vérité** : `config/lab.yml` génère les VMs
  (Vagrantfile), l'inventaire Ansible, `/etc/hosts`, le pare-feu de chaque
  machine et la matrice des flux du rapport.
- **Tout refuser sauf les flux listés** : nftables, règles sur les adresses.
- **TLS partout** avec l'autorité de certification du laboratoire (`lab_pki`).
- **Heure commune** : le contrôleur est le serveur de temps (chrony) ; la
  corrélation et la mesure des délais de détection en dépendent.
- **Isolement vérifié par le code** avant chaque attaque (fermé par défaut).
- **Contrats entre composants** : [contrats.md](contrats.md).

## Décisions

- [ADR-001 : réseau surveillé en LAN segment VMware](decisions/ADR-001-segment-surveille.md)
- Conception complète et justifications : [spécification](../superpowers/specs/2026-11-27-soc-lab-design.md).
