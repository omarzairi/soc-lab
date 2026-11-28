# Plateforme — automatisation, réseau, heure, pare-feu (lot 1)

## Chaîne d'automatisation

```text
hôte : lab.cmd / lab.sh ──► Vagrant ──► VMs (images du magasin local, vérifiées)
                                   └──► contrôleur : Ansible épinglé (venv)
                                              └──► SSH (réseau admin) ──► chaque VM
```

| Élément | Fichier | Rôle |
|---|---|---|
| CLI de l'hôte | `lab.ps1`, `lab.sh`, `scripts/host/` | prérequis, magasin, cycle de vie, attaque |
| VMs | `Vagrantfile`, `vagrant/` | une VM par entrée de `lab.yml`, contrôleur en dernier |
| Amorçage | `scripts/controller/bootstrap.sh` | venv Ansible épinglé, collections, clé SSH |
| Inventaire | `ansible/inventory/lab_inventory.py`, `tools/labconfig/` | hôtes, groupes, règles de pare-feu calculées |
| Socle | rôles `common`, `lab_network`, `chrony`, `nftables`, `lab_pki`, `sensor_capture`, `docker` | voir ci-dessous |
| Sécurité | rôle `isolation`, `playbooks/isolate|connect|verify/isolation.yml` | coupure du NAT, preuve d'isolement |

## Rôles du socle

- `common` : UTC, `/etc/hosts` généré, SSH par clé seulement (mot de passe
  autorisé uniquement sur la cible), journal persistant, mise à niveau initiale.
- `lab_network` : renomme les cartes non gérées par Vagrant (`mon0`,
  `capture0`) d'après leur MAC, les adresse (netplan ou NetworkManager), note
  l'interface NAT.
- `chrony` : le contrôleur sert l'heure (strate 10 quand il est isolé).
- `nftables` : table `inet lab` générée depuis la matrice des flux ; jamais de
  `flush ruleset` (Docker et la table de confinement restent intacts).
- `lab_pki` : AC du laboratoire, clé privée générée sur chaque machine,
  certificat signé par le contrôleur.
- `sensor_capture` : promiscuité et délestages coupés sur `capture0`.

## Reconstruire sur un autre PC

1. Copier le magasin (`lab store export E:\` puis `lab store import E:\`).
2. `git clone`, `lab init`, `lab up --profile <profil>`.
Les secrets sont régénérés sur chaque PC (`.lab/`, hors Git).

## Dépannage

| Symptôme | Piste |
|---|---|
| `lab up` refuse de démarrer | `lab store verify` : image manquante ou altérée |
| Ansible injoignable après `lab isolate` | normal pour `vagrant ssh` ; `lab run`/`lab ssh` passent par le réseau admin |
| `verify mirroring` en échec | ADR-001 (variante vmnet) |
| Pare-feu trop strict | ajouter le flux dans `config/lab.yml`, puis `lab provision --tags platform` |
