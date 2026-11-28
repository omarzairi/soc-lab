# DFIR-IRIS — gestion de cas (lot 7)

Voir [soc-responder.md](soc-responder.md) : IRIS v2.4.29 (licence LGPL-3.0),
déployé par le rôle `iris` depuis le docker-compose officiel (images
épinglées, mémoire bornée), publié en HTTPS sur `https://soar.socmgmt` avec
le certificat de l'ICP du laboratoire. Compte `administrator` et clé d'API
générés (`lab creds`). soc-responder y crée une alerte par incident, avec
l'adresse de l'attaquant en IOC et les techniques ATT&CK en étiquettes ; la
corrélation SOC-COR-01 est escaladée en cas.
