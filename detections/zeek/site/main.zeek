##! Module SOCLab : déclarations communes aux détections Zeek du laboratoire.
##!
##! Les scripts du dossier sont chargés ensemble par __load__.zeek, lui-même
##! chargé par local.zeek (« @load lab ») sur la sonde. Chaque détection lève
##! une « notice » (notice.log, sourcetype Splunk zeek:notice) dont le nom est
##! un contrat partagé (docs/fr/contrats.md, § 9.2) : les recherches Splunk
##! SOC-ALR-01 et SOC-ALR-05 filtrent sur ces noms.

@load base/frameworks/notice

module SOCLab;

export {
    redef enum Notice::Type += {
        ## Scan de ports vertical : une source contacte beaucoup de ports TCP
        ## différents d'une même cible en peu de temps (port-scan.zeek).
        Port_Scan,
        ## Rafale de sessions SSH d'une même source vers une même cible
        ## (ssh-bruteforce.zeek).
        SSH_Bruteforce,
        ## Requête HTTP émise par un outil d'attaque reconnu à son
        ## User-Agent : sqlmap, Nikto, Hydra, moteur de scripts de nmap
        ## (http-attacks.zeek).
        HTTP_Attack_Tool,
        ## Motif d'injection SQL dans l'URI ou dans le corps d'une requête
        ## HTTP (http-attacks.zeek).
        SQL_Injection,
    };

    ## Durée pendant laquelle une notice de même identifiant n'est pas
    ## répétée. Un scan ou un sqlmap produit ainsi UNE notice par couple
    ## attaquant/cible toutes les 5 minutes, et non des milliers : l'analyste
    ## garde la lisibilité, la campagne suivante est quand même signalée.
    const notice_suppression = 5min &redef;
}
