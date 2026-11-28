# =============================================================================
# vagrant/provider_vmware.rb : réglages propres à VMware Workstation
# =============================================================================
# Le réseau surveillé est un « LAN segment » VMware : un commutateur virtuel
# SANS carte côté hôte (Kali ne peut pas joindre le PC physique) et sans DHCP.
# Vagrant ne sait pas déclarer de LAN segment : on ajoute donc la carte
# directement dans le fichier .vmx de la VM (clés « ethernetN.* »).
# Le plugin VMware applique ces clés APRÈS avoir écrit ses propres cartes,
# elles ne sont donc pas écrasées.
# =============================================================================
module LabVmware
  # Identifiant du LAN segment « monitored » (même valeur sur toutes les VMs
  # qui doivent partager ce segment).
  MONITORED_PVN_ID = '52 4c 41 42 00 00 00 10-00 00 00 00 00 00 00 01'.freeze

  module_function

  # nic_index : numéro de la carte segment (après NAT, admin et socmgmt).
  def configure(node, vm, nic_index)
    node.vm.provider :vmware_desktop do |v|
      v.gui = false
      v.linked_clone = true # clone lié : partage le disque de l'image, économise D:
      v.vmx['memsize'] = vm['size']['memory_mb'].to_s
      v.vmx['numvcpus'] = vm['size']['cpus'].to_s
      monitored = vm['nics']['monitored']
      next unless monitored

      prefix = "ethernet#{nic_index}"
      v.vmx["#{prefix}.present"] = 'TRUE'
      v.vmx["#{prefix}.connectionType"] = 'pvn'
      v.vmx["#{prefix}.pvnID"] = MONITORED_PVN_ID
      # Même pilote que les cartes créées par Vagrant (e1000e) : avec deux
      # pilotes différents, l'ordre eth0…ethN dépendrait de l'ordre de
      # chargement au démarrage, et l'adresse d'administration (ou le DHCP
      # du NAT) pourrait tomber sur la carte du segment.
      v.vmx["#{prefix}.virtualDev"] = 'e1000e'
      v.vmx["#{prefix}.addressType"] = 'static'
      v.vmx["#{prefix}.address"] = LabConfig.segment_mac('vmware_desktop', monitored)
    end
  end
end
