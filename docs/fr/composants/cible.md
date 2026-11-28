# Serveur cible — Apache, DVWA, OpenSSH (lot 6)

## Rôle

`target` (192.168.10.20 sur le réseau surveillé) est le serveur attaqué par
les scénarios S1 à S5. Il expose volontairement :

| Service | Pourquoi | Scénario |
|---|---|---|
| OpenSSH (22) avec mot de passe | brute force puis connexion avec le compte deviné | S2, S4 |
| Apache + DVWA (80) | application web vulnérable (injection SQL, envoi de fichier) | S3 |
| ICMP / tous ports | découverte et inondation | S1, S5 |

## Choix

- **DVWA épinglée sur un commit** (`target_web_dvwa_version`) : le comportement
  des failles est identique à chaque construction. Installation automatique :
  base dédiée, utilisateur dédié (mot de passe généré), puis la page
  `setup.php` est appelée par Ansible avec son jeton anti-CSRF.
- **Niveau `low`** par défaut : les injections du cahier fonctionnent sans
  contournement ; les niveaux supérieurs restent disponibles pour aller plus loin.
- **Compte volontairement faible** `webadmin` / `azerty123`, membre de `sudo` :
  le mot de passe figure dans la petite liste utilisée par Hydra (S2), puis le
  compte sert à la phase post-compromission (S4 : création de compte,
  modification de fichier sensible).
- **Authentification SSH par mot de passe seulement sur la cible**
  (`host_vars/target.yml`) ; toutes les autres machines restent en clé SSH.

## Avertissement

Cette machine est **délibérément vulnérable**. Elle n'existe que sur le réseau
surveillé, sans passerelle, isolé avant toute attaque. Ne jamais reproduire
cette configuration hors du laboratoire.

## Vérifier

- `http://192.168.10.20/dvwa/` depuis Kali (identifiants DVWA par défaut :
  `admin` / `password`) ;
- `ssh webadmin@192.168.10.20` depuis Kali.
