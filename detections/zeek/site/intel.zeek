##! Framework Intel de Zeek alimenté par MISP (lot 9) - contrat § 9.2 et § 13.
##!
##! Le fichier ci-dessous est créé par le rôle Ansible « zeek » avec un simple
##! en-tête (aucun indicateur), puis réécrit par l'export MISP (rôle
##! misp_export) quand le lot 9 est actif. Zeek le lit en mode REREAD : toute
##! modification est rechargée automatiquement, sans redémarrage.
##!
##! Quand une adresse, un domaine, une URL ou une empreinte de fichier de ce
##! fichier est VU dans le trafic (connexion, requête DNS, en-tête Host HTTP,
##! certificat, fichier transféré…), Zeek écrit une ligne dans intel.log
##! (sourcetype Splunk zeek:intel). Si l'indicateur porte meta.do_notice=T,
##! une notice Intel::Notice est aussi levée.

@load base/frameworks/intel
# Points d'observation (« seen ») : connexions, DNS, HTTP, TLS, fichiers…
@load frameworks/intel/seen
# Ajoute le champ meta.do_notice (notice sur correspondance).
@load frameworks/intel/do_notice

redef Intel::read_files += { "/opt/zeek/share/zeek/site/lab/intel/misp.intel" };
