# Préparer un PC hôte pour le laboratoire

Le laboratoire tourne entièrement dans des machines virtuelles. L'hôte n'a
besoin que de **deux logiciels** : un hyperviseur et Vagrant. Ansible, Python
et tous les outils de sécurité sont installés *dans* les VMs, automatiquement.

## Combinaisons prises en charge

| Hôte | Hyperviseur | Statut |
|---|---|---|
| Windows 10/11 | VMware Workstation 17.x ou 25H2 | **Recommandé** (testé sur les deux PC de l'équipe) |
| Windows 10/11 | VMware Workstation 26H1 et plus | Fonctionne avec un correctif (voir plus bas) |
| Windows 10/11 | VirtualBox 7.2 | Pris en charge (fournisseur secondaire) |
| Linux | VirtualBox 7.2 | Recommandé sous Linux |
| Linux | VMware Workstation | Déconseillé : deux bugs connus du plugin Vagrant (`vmrun -T player`, droits sur `/dev/vmnet*`) |

## Pourquoi tout est sur le disque D:

Le disque C: du PC de développement n'a que ~32 Go libres. Les images de base
(~13 Go), les VMs (plusieurs dizaines de Go) et les paquets Splunk vont donc sur
D: :

| Élément | Emplacement | Variable |
|---|---|---|
| Vagrant | `D:\Tools\Vagrant` | — |
| Vagrant VMware Utility | `D:\Tools\vagrant-vmware-utility` | — |
| Données Vagrant (images décompressées, plugins) | `D:\vagrant.d` | `VAGRANT_HOME` |
| Magasin d'artefacts (images `.box`, paquets `.deb`, installateurs) | `D:\lab-store` | `LAB_STORE` |
| Fichiers des VMs | dans le dépôt, dossier `.vagrant\` (sur D:) | — |

`lab init` refuse de continuer si `VAGRANT_HOME` ou `LAB_STORE` pointent vers C:.

## Installation sous Windows avec VMware (procédure suivie)

Les installateurs officiels HashiCorp sont conservés dans
`D:\lab-store\installers\` et vérifiés avec les sommes SHA-256 publiées par
HashiCorp avant installation.

1. **Vagrant 2.4.9**, installé dans `D:\Tools\Vagrant`. Une invite UAC s'affiche.
   Attention : l'installateur ignore `VAGRANTAPPDIR` ; la bonne propriété est
   `INSTALLDIR`.
   ```powershell
   msiexec /i D:\lab-store\installers\vagrant_2.4.9_windows_amd64.msi INSTALLDIR="D:\Tools\Vagrant\"
   ```
2. **Vagrant VMware Utility 1.0.24** (service Windows `VagrantVMware`) :
   ```powershell
   msiexec /i D:\lab-store\installers\vagrant-vmware-utility_1.0.24_windows_amd64.msi INSTALLDIR="D:\Tools\vagrant-vmware-utility\"
   ```
3. **Variables d'environnement** (utilisateur), puis rouvrir le terminal :
   ```powershell
   [Environment]::SetEnvironmentVariable('VAGRANT_HOME','D:\vagrant.d','User')
   [Environment]::SetEnvironmentVariable('LAB_STORE','D:\lab-store','User')
   ```
4. **Plugin VMware** pour Vagrant, version épinglée :
   ```powershell
   vagrant plugin install vagrant-vmware-desktop --plugin-version 3.0.5
   ```
5. **Vérification** :
   ```powershell
   vagrant --version                 # Vagrant 2.4.9
   vagrant plugin list               # vagrant-vmware-desktop (3.0.5, global)
   Get-Service VagrantVMware         # Status : Running
   ```

## VMware Workstation 26H1 et plus

Vagrant VMware Utility 1.0.24 ne détecte pas Workstation 26H1, qui est devenu
une application 64 bits. Il suffit d'appliquer le fichier `.reg` publié dans
le ticket [hashicorp/vagrant-vmware-desktop#177](https://github.com/hashicorp/vagrant-vmware-desktop/issues/177),
qui ajoute les clés `WOW6432Node\VMware, Inc.` attendues. `lab init` détecte
la version et affiche la marche à suivre.

## Docker Desktop, WSL2 et Hyper-V

Si Docker Desktop ou WSL2 sont installés, Windows active la plateforme
Hyper-V. VMware fonctionne alors en mode « WHP », plus lent, sans
virtualisation imbriquée. Recommandations :

- **quitter Docker Desktop** pendant l'utilisation du laboratoire : il réserve
  plusieurs Go de mémoire ;
- `lab init` affiche un avertissement quand c'est le cas.

## Images de base : pourquoi un magasin local

Le registre public de HashiCorp (HCP Vagrant), d'où viennent
`bento/ubuntu-24.04` et `kalilinux/rolling`, **ferme le 31 décembre 2026**.
Le laboratoire ne télécharge donc jamais ses images depuis ce registre au
moment de la construction. Elles sont conservées, avec leurs sommes de
contrôle, dans le magasin d'artefacts (`lab store fetch`), qui se copie d'un PC
à l'autre (`lab store export` / `lab store import`, par exemple sur une clé
USB).
