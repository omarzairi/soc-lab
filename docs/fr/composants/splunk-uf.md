# Splunk Universal Forwarder (lot 4.2)

Le forwarder est un petit agent Splunk installé là où naissent les journaux :
la sonde (Suricata, Zeek), le manager Wazuh et le leurre. Il lit les fichiers,
**découpe le JSON à la source** (application `TA-soc-lab`) et les envoie à
l'indexeur sur 9997 en **TLS mutuel** avec accusé de réception (`useACK`).

## Ce que chaque machine envoie

Déclaré par le composant qui produit les journaux, dans `group_vars/` :

| Machine | Fichier | Index | Sourcetype |
|---|---|---|---|
| sensor | `/var/log/suricata/eve.json` | `nids_suricata` | `suricata:eve` |
| sensor | `/opt/zeek/logs/current/<journal>.log` | `nids_zeek` | `zeek:<journal>` |
| wazuh | `/var/ossec/logs/alerts/alerts.json` | `hids_wazuh` | `wazuh:alerts` |
| decoy | `/var/log/cowrie/cowrie.json` | `deception` | `cowrie:json` |

`splunk_uf_extra_groups` ajoute l'utilisateur `splunkfwd` aux groupes Unix qui
donnent la lecture (ex. `wazuh` pour `alerts.json`) : pas de lecture en root.

## Durcissement

- vérification du certificat ET du nom de l'indexeur (`sslVerifyServerName`) ;
- API d'administration locale (8089) désactivée : rien à attaquer sur les
  machines surveillées ;
- compte administrateur local avec mot de passe généré.

## Pourquoi analyser le JSON sur le forwarder

`INDEXED_EXTRACTIONS = json` (méthode du guide officiel Wazuh → Splunk) : les
champs sont indexés et l'horodatage pris dans l'événement (`timestamp`, `ts`),
pas l'heure de lecture : indispensable pour mesurer le délai de détection.
