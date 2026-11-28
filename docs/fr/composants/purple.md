# Lanceur purple — validation continue de la détection (lots 6 et 8)

## Rôle

Le lanceur transforme les attaques du cahier en **code reproductible et
mesuré** : il exécute chaque scénario, interroge Splunk et mesure ce que le SOC
a vu, à quelle vitesse. Il produit le **registre des tests (L4)** et une couche
**ATT&CK Navigator**. Code : [`purple/`](../../../purple/) (Python, bibliothèque
standard + PyYAML), lancé sur le contrôleur par `lab attack`.

## Déroulement de `lab attack <scénarios|all>`

1. **Isolement** (`lab isolate`) puis **preuve d'isolement** (`lab verify
   isolation`) : NAT coupé partout, aucune route par défaut, Internet et DNS
   injoignables depuis Kali ; une VM injoignable = échec.
2. **Instantané** `pre-attack` de toutes les VMs (CLI de l'hôte), marqueur daté.
3. **Verrou** (`purple/interlock.py`) : le lanceur **revérifie** lui-même la
   preuve (vérifiée, < 15 min) et l'instantané (< 12 h), puis crée
   `.lab/attack.lock` (qui empêche `lab connect` de rétablir le NAT) et le
   retire toujours à la fin, même en cas d'erreur.
4. **Scénarios** : `t0` pris sur l'horloge du contrôleur (référence de temps
   du laboratoire), étapes exécutées en SSH sur le réseau d'administration.
5. **Mesures** : pour chaque détection attendue, recherche Splunk répétée
   jusqu'à `min_count` événements ou expiration :
   - **délai de détection** = premier événement (`_time`) − `t0` ;
   - **latence d'ingestion** = moyenne de `_indextime − _time`.
6. **Résultats** : index Splunk `purple` (tableaux de bord Réponse et
   Couverture), `reports/register.md`/`.csv`, `reports/attack-navigator-layer.json`.

Le scénario `benign` (activité légitime) est joué en premier : toute alerte
du SOC déclenchée pendant lui est un **faux positif** inscrit au registre.

## Barrières de sécurité dans le code

- toute adresse IPv4 citée dans une commande doit être dans 192.168.10.0/24 ;
- `--flood` interdit (S5 : 300 paquets à 10/s au plus) ;
- machines autorisées : kali, target, controller ;
- un scénario d'extension (`requires_lot`) n'est joué que si son lot est actif.

## Commandes

```text
lab attack all                     # toute la campagne
lab attack S1 S2 --containment enabled   # avec blocage réel par soc-responder (lot 7)
lab report                         # régénère le registre depuis la dernière campagne
```

Les remarques et corrections de l'équipe (colonnes du cahier) se saisissent
dans `purple/annotations.yml` puis `lab report`.

## Choix

Les commandes sont **adaptées des tests Atomic Red Team** (même technique,
même comportement) plutôt qu'exécutées depuis les fichiers YAML d'ART :
chaque ligne reste lisible et explicable, sans interpréteur à maintenir
(Invoke-AtomicRedTeam exige PowerShell, `atomic-operator` est archivé).
