# Matrice des flux autorisés

> Fichier GÉNÉRÉ par `scripts/tools/render_flows.py` depuis `config/lab.yml` :
> ne pas le modifier à la main (la CI vérifie qu'il est à jour).

Chaque ligne est un flux autorisé ; tout le reste est refusé par le pare-feu
nftables de la machine destinataire (politique « tout refuser sauf »). Les
flux du cahier (tableau 3) sont ceux des lots `hids`, `siem`, `dashboards`
et `monitored-services` ; les autres sont des ajouts justifiés dans la
conception (administration hors bande, extensions).

| Flux | Source | Destination | Port | Réseau | Lot |
|---|---|---|---|---|---|
| ssh-admin | controller | kali | 22/tcp | admin | platform |
| ssh-admin | controller | target | 22/tcp | admin | platform |
| ssh-admin | controller | sensor | 22/tcp | admin | platform |
| ssh-admin | controller | wazuh | 22/tcp | admin | platform |
| ssh-admin | controller | splunk | 22/tcp | admin | platform |
| ssh-admin | controller | grafana | 22/tcp | admin | platform |
| ssh-admin | controller | decoy | 22/tcp | admin | platform |
| ssh-admin | controller | soar | 22/tcp | admin | platform |
| ssh-admin | controller | misp | 22/tcp | admin | platform |
| icmp-admin | controller | kali | icmp | admin | platform |
| icmp-admin | controller | target | icmp | admin | platform |
| icmp-admin | controller | sensor | icmp | admin | platform |
| icmp-admin | controller | wazuh | icmp | admin | platform |
| icmp-admin | controller | splunk | icmp | admin | platform |
| icmp-admin | controller | grafana | icmp | admin | platform |
| icmp-admin | controller | decoy | icmp | admin | platform |
| icmp-admin | controller | soar | icmp | admin | platform |
| icmp-admin | controller | misp | icmp | admin | platform |
| ntp | kali | controller | 123/udp | admin | platform |
| ntp | target | controller | 123/udp | admin | platform |
| ntp | sensor | controller | 123/udp | admin | platform |
| ntp | wazuh | controller | 123/udp | admin | platform |
| ntp | splunk | controller | 123/udp | admin | platform |
| ntp | grafana | controller | 123/udp | admin | platform |
| ntp | decoy | controller | 123/udp | admin | platform |
| ntp | soar | controller | 123/udp | admin | platform |
| ntp | misp | controller | 123/udp | admin | platform |
| ssh-host-controller | hôte (analyste) | controller | 22/tcp | admin | platform |
| wazuh-agent | target | wazuh | 1514,1515/tcp | socmgmt | hids |
| wazuh-agent | decoy | wazuh | 1514,1515/tcp | socmgmt | hids |
| splunk-s2s | sensor | splunk | 9997/tcp | socmgmt | siem |
| splunk-s2s | wazuh | splunk | 9997/tcp | socmgmt | siem |
| splunk-s2s | decoy | splunk | 9997/tcp | socmgmt | siem |
| grafana-splunk-api | grafana | splunk | 8089/tcp | socmgmt | dashboards |
| analyst-splunk | hôte (analyste) | splunk | 8000/tcp | socmgmt | siem |
| analyst-grafana | hôte (analyste) | grafana | 3000/tcp | socmgmt | dashboards |
| monitored-services | kali | target | tous | monitored | platform |
| attacker-callbacks | target | kali | 4444,8080/tcp | monitored | platform |
| runner-splunk-api | controller | splunk | 8089/tcp | socmgmt | siem |
| honeypot | kali | decoy | 22,23/tcp | monitored | deception |
| lateral-decoy | target | decoy | 22/tcp | monitored | deception |
| soar-webhook | splunk | soar | 8443/tcp | socmgmt | response |
| runner-responder | controller | soar | 8443/tcp | socmgmt | response |
| soar-splunk-api | soar | splunk | 8089/tcp | socmgmt | response |
| soar-wazuh-api | soar | wazuh | 55000/tcp | socmgmt | response |
| analyst-iris | hôte (analyste) | soar | 443/tcp | socmgmt | response |
| soar-misp-api | soar | misp | 443/tcp | socmgmt | cti |
| misp-export-pull | sensor | misp | 443/tcp | socmgmt | cti |
| misp-export-pull | splunk | misp | 443/tcp | socmgmt | cti |
| misp-export-pull | controller | misp | 443/tcp | socmgmt | cti |
| analyst-misp | hôte (analyste) | misp | 443/tcp | socmgmt | cti |
