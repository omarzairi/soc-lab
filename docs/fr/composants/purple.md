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
4. **Scénarios** (`purple/campaign.py`) : **avant chaque scénario**, le
   lanceur rejoue `verify/isolation.yml` et recontrôle la preuve (une VM
   redémarrée revient connectée) ; au premier doute, la campagne s'arrête.
   `t0` est pris sur l'horloge du contrôleur (référence de temps du
   laboratoire), les étapes sont exécutées en SSH sur le réseau
   d'administration. Avec le lot 7, le mode de confinement est appliqué
   avant le scénario (refus de jouer s'il ne l'est pas) et les blocages sont
   levés après, même si le scénario échoue.
5. **Mesures** : pour chaque détection attendue, recherche Splunk répétée
   jusqu'à `min_count` événements ou expiration :
   - **délai de détection** = premier événement (`_time`) − `t0` ;
   - **latence d'ingestion** = moyenne de `_indextime − _time`.
6. **Résultats** : index Splunk `purple` (tableaux de bord Réponse et
   Couverture), `reports/register.md`/`.csv`, `reports/attack-navigator-layer.json`.
   La campagne est **toujours archivée** (`reports/runs/<date>.json`), même
   arrêtée : une erreur (Splunk injoignable, levée des blocages en échec…)
   est inscrite au registre (« ERREUR : … ») et n'efface pas les autres
   résultats ; le code de retour vaut alors 1.

Le scénario `benign` (activité légitime) est joué en premier : toute alerte
du SOC déclenchée pendant lui est un **faux positif** inscrit au registre.

## Barrières de sécurité dans le code

Vérifiées par `purple/scenarios.py` avant toute campagne (un seul scénario
invalide = aucune attaque) :

- cibles possibles : les seules VMs du réseau surveillé (192.168.10.10, .20,
  .30) — ni la passerelle `.1`, ni masque (`/24`), ni plage (`10-20`), ni URL
  vers une autre machine ;
- trafic borné : `--flood`, `--faster`, `--fast`, `while true` interdits ;
  `hping3` exige `-c` (1000 paquets au plus) et un intervalle d'au moins
  10 ms ; `nmap --min-rate` limité à 1000 ;
- délai d'étape plafonné à 900 s ;
- machines autorisées : kali, target, controller ;
- un scénario d'extension (`requires_lot`) n'est joué que si son lot est actif.

## Verrou resté en place

Si le contrôleur s'arrête brutalement pendant une campagne (coupure, VM
détruite), `.lab/attack.lock` peut rester : `lab connect` refuse alors de
rétablir le NAT. La campagne tourne dans la session SSH ouverte par
`lab attack` sur l'hôte : après avoir vérifié qu'aucune commande `lab attack`
n'est encore ouverte (sur l'hôte et chez les coéquipiers), supprimer
`.lab/attack.lock` à la main, puis `lab connect`. Le fichier n'est
jamais supprimé automatiquement : un verrou « périmé » mal détecté
rouvrirait Internet en pleine attaque.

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
