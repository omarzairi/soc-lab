# Kali Linux — poste attaquant (lot 6)

## Éthique et cadre (cahier § 4.7)

Les outils offensifs ne sont utilisés **que dans ce laboratoire isolé**, jamais
contre une machine de l'école ou d'Internet. Le code l'impose :

- Kali n'a pas d'adresse sur le réseau du SOC ; son interface NAT est coupée
  avant toute attaque et sa sortie limitée au réseau surveillé (table
  `inet lab_isolation`) ;
- le lanceur refuse toute cible hors de 192.168.10.0/24 et toute inondation
  illimitée.

## Outils installés (rôle `kali`)

nmap (S1), hydra (S2), nikto et sqlmap (S3), sshpass (S4, X7, X9), hping3
(S5), netcat (X2). La liste de mots de passe et la charge utile **inoffensive**
`lab-implant.sh` sont dans `/opt/purple/`. Le serveur HTTP de démonstration
(`lab-http.service`, port 8080) n'est démarré que pendant le scénario X3.
