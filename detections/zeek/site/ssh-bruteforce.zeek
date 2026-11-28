##! Brute force SSH (scénario S2, Hydra) - T1110.001 Password Guessing.
##!
##! Deux détections complémentaires :
##!
##! 1. SOCLab::SSH_Bruteforce (ce script) : compte les SESSIONS SSH d'une même
##!    source vers une même cible. Une session est reconnue à la bannière du
##!    client (« SSH-2.0-… », événement ssh_client_version) : la détection est
##!    protocolaire, elle fonctionne aussi sur un port SSH non standard, ce que
##!    la règle Suricata 1000007 (SYN vers le port 22) ne fait pas.
##!
##! 2. SSH::Password_Guessing (script fourni par Zeek, réglé ici) : Zeek
##!    déduit l'échec d'authentification de la taille des paquets chiffrés
##!    (heuristique) et lève la notice après N échecs. Valeur par défaut :
##!    30 échecs ; abaissée à 10 pour la petite liste de mots de passe du
##!    laboratoire (purple/wordlists/ssh-passwords.txt).
##!
##! Faux positifs : un administrateur qui ouvre beaucoup de sessions (scripts,
##! scp en boucle). Le contrôleur Ansible passe par le réseau d'administration,
##! invisible pour la sonde.

@load base/frameworks/sumstats
@load base/protocols/ssh
@load protocols/ssh/detect-bruteforcing
@load ./main

module SOCLab;

export {
    ## Nombre de sessions SSH (même source -> même cible) dans la fenêtre au-
    ## delà duquel la notice est levée. Hydra ouvre une session par lot de
    ## tentatives (OpenSSH coupe après 6 échecs) : 5 sessions en 2 minutes
    ## sont atteintes dès les premières dizaines d'essais, alors qu'un humain
    ## en ouvre une ou deux.
    const ssh_bruteforce_threshold = 5.0 &redef;

    ## Fenêtre d'observation SumStats.
    const ssh_bruteforce_interval = 2min &redef;
}

# Réglage de la détection intégrée de Zeek (notice SSH::Password_Guessing).
redef SSH::password_guesses_limit = 10.0;

event zeek_init()
    {
    local r1 = SumStats::Reducer($stream="soclab.ssh_sessions", $apply=set(SumStats::SUM));
    SumStats::create(SumStats::SumStat(
        $name="soclab-ssh-bruteforce",
        $epoch=ssh_bruteforce_interval,
        $reducers=set(r1),
        $threshold_val(key: SumStats::Key, result: SumStats::Result) =
            {
            return result["soclab.ssh_sessions"]$sum;
            },
        $threshold=ssh_bruteforce_threshold,
        $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
            {
            local victim = to_addr(key$str);
            NOTICE(Notice::Info($note=SSH_Bruteforce,
                                $msg=fmt("%s opened %.0f SSH sessions to %s within %s",
                                         key$host, result["soclab.ssh_sessions"]$sum,
                                         victim, ssh_bruteforce_interval),
                                $src=key$host,
                                $dst=victim,
                                $identifier=cat(key$host, "-", victim),
                                $suppress_for=notice_suppression));
            }));
    }

# Bannière du client SSH reçue : une nouvelle session SSH commence.
event ssh_client_version(c: connection, version: string)
    {
    SumStats::observe("soclab.ssh_sessions",
                      SumStats::Key($host=c$id$orig_h, $str=cat(c$id$resp_h)),
                      SumStats::Observation($num=1));
    }
