# ADR-001 — Réseau surveillé : « LAN segment » VMware et capture en promiscuité

- **Statut** : proposé, à valider sur le PC de test (recette, étape 1).
- **Date** : 2026-11-28.

## Contexte

Le cahier exige un réseau surveillé où la sonde voit le trafic entre Kali et
la cible, et que ce réseau soit isolé. Le fournisseur Vagrant VMware crée,
pour tout `private_network`, un réseau hôte avec un adaptateur sur l'hôte
Windows : Kali pourrait alors joindre l'hôte.

## Décision

Les cartes du réseau surveillé sont des **LAN segments** VMware (`pvn`),
déclarées par `v.vmx` dans le Vagrantfile, avec une MAC déterministe ;
Ansible les renomme `mon0`/`capture0` et les adresse. Un LAN segment n'a ni
adaptateur hôte, ni DHCP, ni passerelle. Sous VirtualBox : réseau interne
avec `--nic-promisc allow-all` sur la carte d'écoute.

## Conséquences et vérification

La capture du trafic d'autres VM sur un LAN segment est confirmée par VMware
sur hôte Linux, **pas documentée sur hôte Windows** : `lab verify mirroring`
le prouve automatiquement (tcpdump sur `capture0` pendant des pings Kali →
cible).

**Repli** si la vérification échoue : vmnet personnalisé sans adaptateur hôte
(`connectionType = "custom"`, `vnet = "vmnet10"`), créé avec
`vnetlib64.exe -- add vnet vmnet10`, `set vnet vmnet10 addr 192.168.10.0`,
`remove adapter vmnet10`, puis même vérification.

Résultat de la recette : _à compléter (date, hôte, option retenue, sortie de
`lab verify mirroring`)_.
