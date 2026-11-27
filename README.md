# SOC de laboratoire — ENICarthage 3 INFO (édition 4 membres)

Centre d'opérations de sécurité (SOC) de laboratoire, entièrement automatisé et
portable : détection réseau (Suricata, Zeek), détection hôte (Wazuh),
centralisation (Splunk), tableaux de bord (Grafana), attaques reproductibles
depuis Kali Linux, plus trois extensions : réponse automatisée, validation
continue de la détection, déception et renseignement sur la menace.

- Cahier des charges : [`Cahier_des_charges_Projet_SOC_3INFO.pdf`](Cahier_des_charges_Projet_SOC_3INFO.pdf)
- Conception : [`docs/superpowers/specs/2026-11-27-soc-lab-design.md`](docs/superpowers/specs/2026-11-27-soc-lab-design.md)

## Démarrage rapide

Prérequis sur l'hôte : un hyperviseur (VMware Workstation 17 recommandé, ou
VirtualBox 7) et Vagrant. Voir [`docs/fr/installation-hote.md`](docs/fr/installation-hote.md).

```powershell
.\lab.cmd init          # vérifie l'hôte, crée la clé SSH du laboratoire
.\lab.cmd store fetch   # télécharge et vérifie les images et paquets épinglés
.\lab.cmd up            # crée et provisionne les machines virtuelles
.\lab.cmd verify        # prouve que le laboratoire fonctionne
```

Sous Linux, remplacer `.\lab.cmd` par `./lab.sh`.

## Organisation du dépôt

| Dossier | Contenu |
|---|---|
| `config/` | Source unique de vérité : topologie (`lab.yml`), artefacts épinglés, versions |
| `ansible/` | Rôles et playbooks qui configurent chaque machine |
| `scripts/` | Interface en ligne de commande de l'hôte, amorçage du contrôleur, CI |
| `tools/` | Bibliothèque Python `labconfig` (inventaire, règles de pare-feu) |
| `docs/fr/` | Documentation technique en français |
