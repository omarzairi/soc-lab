# MISP — renseignement sur la menace (lot 9)

MISP (`misp`, https://misp.socmgmt) stocke et partage des **indicateurs de
compromission** (IOC). Dans le laboratoire, il ferme la boucle
**détecter → répondre → partager → détecter plus vite** :

1. **Campagne décrite en code** (rôle `misp`) : adresse de l'attaquant,
   domaine C2 fictif `c2.lab-campaign.example`, User-Agents d'outils,
   empreinte SHA-256 de `lab-implant.sh`.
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

À vérifier sur le PC de test : étiquettes exactes des images misp-docker
(`misp-core`, `misp-modules`) et chemin des certificats nginx dans l'image.
