##! Attaques web (scénario S3 : Nikto puis sqlmap contre DVWA).
##!
##! 1. SOCLab::HTTP_Attack_Tool : le User-Agent d'une requête désigne un outil
##!    d'attaque (sqlmap, Nikto, Hydra, moteur de scripts de nmap). Indice
##!    falsifiable (l'outil peut changer son User-Agent) mais quasi sans faux
##!    positif. T1595.002 / T1190 / T1110 selon l'outil (champ « sub »).
##!
##! 2. SOCLab::SQL_Injection : un motif d'injection SQL apparaît dans l'URI
##!    décodée ou dans le corps (POST) d'une requête. Même logique que les
##!    règles Suricata 1000002/1000003, mais Zeek travaille sur l'URI déjà
##!    décodée par son analyseur HTTP et sur le corps livré par
##!    http_entity_data. T1190.
##!
##! Zeek complète ici Suricata : la notice porte l'identifiant de connexion
##! (uid) qui relie, dans Splunk, l'alerte à http.log, conn.log et files.log.

@load base/protocols/http
@load ./main

module SOCLab;

export {
    ## User-Agent des outils d'attaque reconnus (nom de l'outil -> motif).
    ## Les motifs sont écrits insensibles à la casse lettre par lettre
    ## ([sS]…), forme acceptée par toutes les versions de Zeek.
    ## - sqlmap : « sqlmap/1.x#stable (https://sqlmap.org) » ;
    ## - Nikto  : « Nikto/… » (anciennes versions) ou la chaîne Chrome 74 FIXE
    ##            utilisée par défaut depuis Nikto 2.5.0 ;
    ## - Hydra  : « Mozilla/4.0 (Hydra) » ou « Mozilla/5.0 (Hydra) » ;
    ## - nmap   : « … Nmap Scripting Engine … » (scripts NSE, option -sC/-A).
    const attack_tool_user_agents: table[string] of pattern = {
        ["sqlmap"] = /[sS][qQ][lL][mM][aA][pP]\//,
        ["nikto"] = /[nN][iI][kK][tT][oO]|Chrome\/74\.0\.3729\.169 Safari\/537\.36/,
        ["hydra"] = /\([hH][yY][dD][rR][aA]/,
        ["nmap"] = /Nmap Scripting Engine/
    } &redef;

    ## Motifs d'injection SQL (mêmes familles que la règle Suricata 1000002) :
    ## UNION [ALL] SELECT ; ' OR 'x'='x ; AND 1234=1234 ; fonctions de délai
    ## ou d'erreur MySQL (SLEEP, BENCHMARK, EXTRACTVALUE, UPDATEXML,
    ## GTID_SUBSET, FLOOR(RAND) ; information_schema ; ORDER BY n--.
    const sql_injection_pattern =
          /[uU][nN][iI][oO][nN]([[:space:]]|\/\*[^*]*\*\/)+([aA][lL][lL][[:space:]]+)?[sS][eE][lL][eE][cC][tT]/
        | /['")][[:space:]]*([oO][rR]|[aA][nN][dD])[[:space:]]+['"]?[[:alnum:]_]+['"]?[[:space:]]*(=|[lL][iI][kK][eE])/
        | /[[:space:]]([oO][rR]|[aA][nN][dD])[[:space:]]+[0-9]+[[:space:]]*=[[:space:]]*[0-9]+/
        | /([sS][lL][eE][eE][pP]|[bB][eE][nN][cC][hH][mM][aA][rR][kK]|[eE][xX][tT][rR][aA][cC][tT][vV][aA][lL][uU][eE]|[uU][pP][dD][aA][tT][eE][xX][mM][lL]|[gG][tT][iI][dD]_[sS][uU][bB][sS][eE][tT])[[:space:]]*\(/
        | /[fF][lL][oO][oO][rR][[:space:]]*\([[:space:]]*[rR][aA][nN][dD][[:space:]]*\(/
        | /[iI][nN][fF][oO][rR][mM][aA][tT][iI][oO][nN]_[sS][cC][hH][eE][mM][aA]/
        | /[oO][rR][dD][eE][rR][[:space:]]+[bB][yY][[:space:]]+[0-9]+[[:space:]]*(--|[#])/ &redef;

    ## Nombre maximal d'octets du corps de requête examinés : un formulaire
    ## tient en quelques centaines d'octets ; inutile d'analyser un gros
    ## téléversement.
    const sql_injection_body_limit: int = 4096 &redef;
}

event http_header(c: connection, is_orig: bool, name: string, value: string)
    {
    # Seuls les en-têtes envoyés par le client nous intéressent ; Zeek met
    # le nom de l'en-tête en majuscules.
    if ( ! is_orig || name != "USER-AGENT" )
        return;

    for ( tool, ua_pattern in attack_tool_user_agents )
        {
        if ( ! (ua_pattern in value) )
            next;

        NOTICE(Notice::Info($note=HTTP_Attack_Tool,
                            $msg=fmt("HTTP request from attack tool %s", tool),
                            $sub=value,
                            $conn=c,
                            $identifier=cat(c$id$orig_h, "-", c$id$resp_h, "-", tool),
                            $suppress_for=notice_suppression));
        return;
        }
    }

# Recherche commune à l'URI et au corps. Les formulaires encodent l'espace
# en « + » : on le remplace avant la recherche, comme url_decode côté Suricata.
function check_sql_injection(c: connection, location: string, text: string)
    {
    local normalized = subst_string(text, "+", " ");
    if ( ! (sql_injection_pattern in normalized) )
        return;

    NOTICE(Notice::Info($note=SQL_Injection,
                        $msg=fmt("SQL injection pattern in HTTP request %s", location),
                        $sub=sub_bytes(normalized, 1, 200),
                        $conn=c,
                        $identifier=cat(c$id$orig_h, "-", c$id$resp_h),
                        $suppress_for=notice_suppression));
    }

# URI déjà décodée (%27 -> ') par l'analyseur HTTP de Zeek.
event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    check_sql_injection(c, "URI", unescaped_URI);
    }

# Corps de la requête (POST), livré par morceaux : on le décode nous-mêmes.
event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! is_orig )
        return;

    check_sql_injection(c, "body", unescape_URI(sub_bytes(data, 1, sql_injection_body_limit)));
    }
