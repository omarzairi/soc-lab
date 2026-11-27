# =============================================================================
# vagrant/provider_virtualbox.rb : réglages propres à VirtualBox
# =============================================================================
# Le réseau surveillé est un « réseau interne » VirtualBox (intnet) : un
# commutateur virtuel sans carte côté hôte. La carte d'écoute de la sonde
# reçoit l'option « promiscuous allow-all » pour voir le trafic des autres VMs.
# Sous Linux, VirtualBox limite les réseaux hôte-seulement à 192.168.56.0/21 :
# ajouter « * 192.168.0.0/16 » dans /etc/vbox/networks.conf (voir la doc).
# =============================================================================
module LabVirtualbox
  module_function

  # nic_index : numéro de la carte segment côté Vagrant (0 = NAT) ;
  # VirtualBox numérote ses cartes à partir de 1, d'où « nic_index + 1 ».
  def configure(node, vm, nic_index)
    node.vm.provider :virtualbox do |vb, override|
      vb.memory = vm['size']['memory_mb']
      vb.cpus = vm['size']['cpus']
      vb.linked_clone = true
      monitored = vm['nics']['monitored']
      next unless monitored

      # Déclaré ICI (override) et non dans le Vagrantfile : VMware ne doit pas
      # voir ce réseau, sinon il créerait une carte hôte sur 192.168.10.0/24.
      override.vm.network 'private_network',
                          virtualbox__intnet: 'lab-monitored',
                          auto_config: false, # adresse posée par Ansible (rôle lab_network)
                          mac: LabConfig.segment_mac('virtualbox', monitored),
                          ip: monitored == 'capture' ? '192.168.10.254' : monitored
      vb.customize ['modifyvm', :id, "--nic-promisc#{nic_index + 1}", 'allow-all'] if monitored == 'capture'
    end
  end
end
