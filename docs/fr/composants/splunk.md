# Splunk — SIEM du laboratoire (lot 4)

## Rôle

Splunk Enterprise (`splunk`, 192.168.20.30) **centralise** les trois sources
du cahier — Suricata, Zeek, Wazuh — plus celles des extensions (leurre,
réponse, scénarios). Il les **normalise** (mêmes noms de champs partout), les
**corrèle** (une même source vue par le réseau et par l'hôte) et **alerte**.

| Élément | Où |
|---|---|
| Installation, TLS, index, comptes | rôle `splunk` |
| Forwarders | rôle `splunk_uf` ([splunk-uf.md](splunk-uf.md)) |
| Normalisation | application `detections/splunk/apps/TA-soc-lab` |
| Recherches, alertes, corrélations | application `detections/splunk/apps/soc_lab` ([recherches-spl.md](recherches-spl.md)) |

## Installation depuis le magasin d'artefacts

Le paquet (1,58 Go) est téléchargé **une seule fois** sur l'hôte (`lab store
fetch`), monté en lecture seule sur le contrôleur, copié sur la VM puis
**vérifié en SHA-512** (`config/artifacts.tsv`) avant installation : un
paquet incomplet ou altéré est refusé avec un message clair. Le compte `admin`
est créé au premier démarrage par `user-seed.conf` (mot de passe généré).

## TLS partout (ICP du laboratoire)

| Port | Usage | Certificat |
|---|---|---|
| 8000 | Splunk Web (analyste) | `host-fullchain.crt` + `host.key` |
| 8089 | API REST (Grafana, purple, soc-responder) | `host.pem` |
| 9997 | réception des forwarders, **TLS mutuel** | `host.pem`, certificat client exigé |

Le TLS mutuel sur 9997 empêche une machine non autorisée d'injecter des
événements dans le SIEM : seul un forwarder muni d'un certificat signé par
l'AC du laboratoire est accepté.

## Index

`nids_suricata`, `nids_zeek`, `hids_wazuh` (cahier) ; `deception`, `cti`,
`soar`, `purple`, `soc_risk` (extensions). Un index par source permet des
droits, une rétention et des recherches ciblées. Générés depuis
`soc_indexes` (`group_vars/all/soc.yml`).

## Comptes de service et jetons d'API

| Compte | Rôle Splunk | Client |
|---|---|---|
| `svc_grafana` | `lab_readonly` (recherche sur les index SOC) | Grafana |
| `svc_runner` | `lab_writer` (+ écriture par API, audit) | lanceur purple |
| `svc_responder` | `lab_writer` | soc-responder |

Un jeton par compte, émis une seule fois et rangé sur le contrôleur
(`.lab/secrets/splunk_token_*`, hors Git) ; un jeton invalide (Splunk
réinstallé) est détecté et réémis automatiquement.

## Licence

Par défaut, la **licence d'essai de 60 jours** (date d'installation notée dans
`/etc/lab/splunk-install-date`). La licence gratuite *Free* n'a ni alertes ni
authentification : inutilisable ici. Recommandé : la licence **Developer**
(10 Go/jour, 6 mois, inscription gratuite) : déposer le fichier dans
`.lab/splunk.lic`, puis `lab provision --tags splunk`.

## Vérification

`lab verify siem` : index présents, forwarders connectés, données récentes
des trois sources, champs normalisés présents (cahier 4.3), recherches en place.

## À vérifier sur le PC de test

- Message de première connexion de Splunk 10 (changement de mot de passe) ;
- capacité `edit_tcp` suffisante pour `receivers/simple`.
