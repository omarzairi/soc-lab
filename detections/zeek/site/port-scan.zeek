##! Détection de scan de ports (scénario S1, nmap) - T1046 Network Service Discovery.
##!
##! Principe : pour chaque couple (source, cible), on compte les ports TCP
##! DIFFÉRENTS contactés pendant une fenêtre glissante, avec le framework
##! SumStats de Zeek (statistiques agrégées en mémoire). Dès que le nombre de
##! ports distincts atteint le seuil, la notice SOCLab::Port_Scan est levée.
##!
##! Différence avec la règle Suricata 1000001 : Suricata compte des PAQUETS
##! SYN ; Zeek raisonne en CONNEXIONS et en ports distincts. Un client qui
##! ouvre 200 connexions vers le port 80 n'est pas un scanneur pour Zeek (un
##! seul port), alors qu'un nmap qui teste 1 000 ports l'est immédiatement.
##!
##! Faux positifs : un poste qui interroge réellement de nombreux services
##! d'une même machine (outil de supervision) ; aucun dans le laboratoire.
##! Réglage : seuil et fenêtre modifiables par « redef » sans toucher au code.

@load base/frameworks/sumstats
@load ./main

module SOCLab;

export {
    ## Nombre de ports TCP distincts d'une même cible à partir duquel une
    ## source est considérée comme un scanneur. nmap teste 1 000 ports par
    ## défaut : 25 laisse une marge large au-dessus du trafic normal (quelques
    ## ports : 22, 80, 443) tout en détectant un scan même partiel.
    const port_scan_threshold = 25.0 &redef;

    ## Fenêtre d'observation (« epoch » SumStats) : les compteurs repartent
    ## de zéro à chaque fenêtre.
    const port_scan_interval = 2min &redef;
}

event zeek_init()
    {
    # Réducteur UNIQUE : nombre de valeurs différentes observées (ici, les
    # numéros de port).
    local r1 = SumStats::Reducer($stream="soclab.port_scan", $apply=set(SumStats::UNIQUE));
    SumStats::create(SumStats::SumStat(
        $name="soclab-port-scan",
        $epoch=port_scan_interval,
        $reducers=set(r1),
        # Valeur comparée au seuil : le nombre de ports distincts (converti
        # en double, type attendu par SumStats).
        $threshold_val(key: SumStats::Key, result: SumStats::Result) =
            {
            return result["soclab.port_scan"]$unique + 0.0;
            },
        $threshold=port_scan_threshold,
        # Appelé dès que le seuil est franchi (sans attendre la fin de la
        # fenêtre) : la notice part en quelques millisecondes.
        $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
            {
            local victim = to_addr(key$str);
            NOTICE(Notice::Info($note=Port_Scan,
                                $msg=fmt("%s scanned at least %d distinct TCP ports of %s within %s",
                                         key$host, result["soclab.port_scan"]$unique,
                                         victim, port_scan_interval),
                                $src=key$host,
                                $dst=victim,
                                $identifier=cat(key$host, "-", victim),
                                $suppress_for=notice_suppression));
            }));
    }

# new_connection est levé au PREMIER paquet de chaque connexion (le SYN pour
# TCP) : la détection n'attend ni la réponse de la cible ni la fin de la
# connexion, contrairement à une analyse de conn.log.
event new_connection(c: connection)
    {
    if ( get_port_transport_proto(c$id$resp_p) != tcp )
        return;

    SumStats::observe("soclab.port_scan",
                      SumStats::Key($host=c$id$orig_h, $str=cat(c$id$resp_h)),
                      SumStats::Observation($num=port_to_count(c$id$resp_p)));
    }
