##! Détections Zeek du laboratoire SOC (module SOCLab).
##!
##! Déployé par le rôle Ansible « zeek » dans /opt/zeek/share/zeek/site/lab/ ;
##! « @load lab » dans local.zeek charge ce fichier, qui charge à son tour
##! chaque script. Tests : detections/tests/zeek/run.sh.

@load ./main
@load ./port-scan
@load ./ssh-bruteforce
@load ./http-attacks
@load ./intel
