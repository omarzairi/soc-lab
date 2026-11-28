# MISP — renseignement sur la menace (lot 9)

MISP (`misp`, https://misp.socmgmt) stocke et partage des **indicateurs de
compromission** (IOC). Dans le laboratoire, il ferme la boucle
**détecter → répondre → partager → détecter plus vite** :

1. **Campagne décrite en code** (rôle `misp`) : domaine C2 fictif
   `c2.lab-campaign.example` et empreinte SHA-256 de `lab-implant.sh`
   (indicateurs exportés, `to_ids`) ; adresse de l'attaquant et User-Agents
   d'outils en simple contexte (`to_ids: false`), sans quoi SOC-ALR-10 se
   déclencherait sur tout le trafic de Kali, ligne de base comprise.
2. **Exports automatiques** toutes les 15 min (rôle `misp_export`,
   `POST /attributes/restSearch`, routes modernes ; les anciennes
   `/events/nids` et `/events/csv` sont dépréciées) :
   - règles Suricata `misp.rules` (rechargées à chaud) ;
   - fichier Intel de Zeek `misp.intel` → `intel.log` ;
   - lookup Splunk `misp_ioc.csv` → alerte **SOC-ALR-10 IOC MISP**.
   Écriture atomique : si MISP ne répond pas, l'ancien fichier reste.
3. **Retour d'expérience** : soc-responder signale (« sighting ») à MISP
   l'adresse confirmée par le leurre.

Mémoire : misp-docker est prévu pour 6 à 8 Go ; tampon InnoDB ramené à
512 Mo et mémoire PHP à 1 Go pour tenir dans la VM (5 Go en profil `full`).

Conteneurs : depuis misp-docker 2.5.x, `misp-core` ne contient plus que
PHP-FPM (FastCGI sur 9002, réseau interne) ; le HTTPS est servi par
`misp-nginx` (même étiquette que `misp-core`, utilisateur nginx UID 101,
port 8443 publié en 443 sur l'adresse de gestion SOC, certificats montés dans
`/etc/nginx/certs/{cert,key}.pem`, groupe `lab-pki` pour lire la clé).
Étiquettes `misp-core`, `misp-nginx` et `misp-modules` vérifiées sur
ghcr.io/misp/misp-docker.
