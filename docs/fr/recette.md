# Procédure de recette sur le PC de test (profil `full`)

Le code a été écrit sur un PC de 16 Go **sans pouvoir lancer les VMs** ; cette
recette est donc la première exécution réelle. Suivre les étapes dans l'ordre
et cocher. En cas d'échec : noter le message, corriger, `lab provision --tags <lot>`.

## 0. Préparation de l'hôte

- [ ] VMware Workstation 17 + Vagrant 2.4.9 + plugin `vagrant-vmware-desktop`
      + Vagrant VMware Utility ([installation-hote.md](installation-hote.md)).
- [ ] Docker Desktop **arrêté** (sinon VMware tourne en mode Hyper-V, plus lent).
- [ ] `git clone` du dépôt sur un disque avec ≥ 150 Go libres.
- [ ] `.\lab.cmd init` (crée `.lab/`).
- [ ] `.\lab.cmd store fetch` **ou** `.\lab.cmd store import <clé USB>` puis
      `.\lab.cmd store verify` → « Magasin complet et intact ». Le magasin
      contient aussi les 10 paquets Zeek 8.0.11 épinglés (≈ 70 Mo) : Zeek
      n'est plus installé depuis le dépôt OBS, dont la clé expirait le 2026-12-02.
- [ ] (Recommandé) licence Splunk Developer déposée dans `.lab\splunk.lic`.

## 1. Plateforme (lot 1)

- [ ] `.\lab.cmd up --profile full` (contrôleur en dernier), puis `.\lab.cmd provision` (Ansible).
- [ ] **Segment surveillé** (ADR-001) : dans VMware, kali/target/sensor/decoy ont
      une carte sur un « LAN segment » ; aucune adresse 192.168.10.x sur l'hôte.
- [ ] **Ordre des cartes** : sur kali, target et sensor, `ip -br link` montre la
      carte de MAC `00:50:56:3a:10:xx` renommée `mon0` (ou `capture0`) et
      l'adresse d'administration sur une autre carte (même pilote e1000e pour
      toutes les cartes, sinon l'ordre `eth0…ethN` dépendrait du démarrage).
- [ ] `.\lab.cmd verify platform` puis `.\lab.cmd verify mirroring`
      (la sonde voit le trafic Kali ↔ cible). Si échec : variante « vmnet sans
      adaptateur hôte » décrite dans l'ADR-001.
- [ ] Deuxième `.\lab.cmd provision` : aucun changement (`changed=0`).
- [ ] `.\lab.cmd snapshot base`.

## 2. Composants

- [ ] `.\lab.cmd verify nids` · `verify hids` · `verify siem` · `verify dashboards`.
- [ ] `.\lab.cmd creds` puis `.\lab.cmd trust` ; ouvrir Splunk (8000) et
      Grafana (3000) depuis l'hôte, sans alerte de certificat.
- [ ] Extensions (si activées dans `config/lab.yml`) : `verify response`,
      `verify deception`, `verify cti`.

## 3. Sécurité puis attaques (lot 6)

- [ ] `.\lab.cmd isolate` puis `.\lab.cmd verify isolation` → « Laboratoire isolé ».
- [ ] Test « fermé par défaut » : arrêter une VM (`vagrant halt target`),
      `.\lab.cmd verify isolation` doit ÉCHOUER ; la redémarrer, re-isoler.
- [ ] `.\lab.cmd attack all` → `reports\register.md`, `register.csv`,
      `attack-navigator-layer.json` ; tableaux de bord remplis.
- [ ] Lot 7 : `.\lab.cmd attack S1 S2 --containment enabled` → Kali bloqué,
      cas IRIS, MTTR affiché.
- [ ] `.\lab.cmd connect` (refusé pendant une campagne, accepté après).
- [ ] Périmètre de l'attaque : avec une VM arrêtée, `.\lab.cmd attack S1`
      annonce « Isolement du laboratoire (<VMs démarrées>) » sans elle ; une VM
      démarrée hors de `lab up --only` est bien isolée et vérifiée.

## 4. Fin du projet

- [ ] `.\lab.cmd untrust` sur chaque PC où `lab trust` a été lancé (l'AC du
      laboratoire ne doit pas rester une autorité racine de confiance).

## Points vérifiés seulement sur les sources amont

Corrigés d'après les fichiers des projets aux versions épinglées, mais jamais
exécutés : à confirmer au premier lancement.

- [ ] **MISP** : `docker compose -f /opt/misp/compose.yml ps` montre
      `misp-nginx` « healthy » et `misp-core` en marche ; le premier démarrage
      (schéma, mises à jour, galaxies) tient dans les 30 min d'attente du rôle.
      `docker inspect misp-redis-1` ne contient pas le mot de passe de Valkey,
      et misp-core s'y connecte (pas d'erreur Redis dans `docker logs`).
- [ ] **IRIS** : la base `iris_db` est créée au premier démarrage
      (`docker logs iris-db-1` sans erreur sur `\c iris_db`) ; le conteneur
      nginx (www-data) lit la clé TLS et passe « healthy » ; RabbitMQ sans
      alarme mémoire (`docker exec iris-rabbitmq-1 rabbitmq-diagnostics alarms`).
- [ ] **soc-responder → IRIS** : le conteneur joint IRIS par
      `https://soar.socmgmt` (port publié par un AUTRE projet compose sur la
      même VM). Non vérifié : l'isolement entre réseaux Docker et les règles
      nftables de la VM peuvent bloquer ce trajet. `verify response` le teste
      (événement d'audit `case` exigé) ; en cas d'échec, lire
      `index=soar event_type=error`.
- [ ] **soc-responder** : `verify response` réussit (alerte synthétique
      SOC-ALR-02, 192.0.2.1 → 192.0.2.2 : audit `received`, `case`,
      `skipped/refused`, aucun blocage) ; il laisse une alerte de test dans IRIS.
- [ ] **Splunk** : les jetons sont émis sans erreur juste après le
      redémarrage (attente de `services/kvstore/status` à « ready ») ;
      `ls -l /opt/splunk` et `/opt/splunkforwarder` : tout appartient au compte
      de service ; deuxième passage sans réécriture de `user-seed.conf`.
- [ ] **Grafana** : `verify dashboards` échoue si l'on révoque le jeton
      svc_grafana (preuve que le test de santé d'Infinity appelle Splunk) ;
      les panneaux s'affichent tous à l'ouverture (quota de 20 recherches).
- [ ] **Déception** : `verify deception` lit la bannière exacte de Cowrie et
      une ligne fraîche de `cowrie.json` ; une connexion avec le compte appât
      (jeton piège) aboutit.
- [ ] **Après `lab isolate`** : un nouveau `lab provision` passe sans accès à
      Internet (Grafana, agents et manager Wazuh déjà installés).

## Points marqués « À vérifier » dans les fiches

Chaque fiche de `docs/fr/composants/` liste ce qui n'a pas pu être confirmé
sans exécution (noms de champs, étiquettes d'images, options de configuration).
Les reprendre ici au fur et à mesure, puis consigner les corrections dans
l'historique Git (`fix(<composant>): …`).
