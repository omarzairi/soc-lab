# -*- mode: ruby -*-
# =============================================================================
# Vagrantfile : création des machines virtuelles du laboratoire SOC
# =============================================================================
# Ne contient aucune valeur en dur : machines, adresses et tailles viennent de
# config/lab.yml ; images épinglées de config/artifacts.tsv.
# Utiliser « lab up » plutôt que « vagrant up » : la CLI vérifie d'abord le
# magasin d'artefacts et fixe le profil et l'hyperviseur.
#
# Cartes réseau de chaque VM, dans l'ordre :
#   0 : NAT (imposée par Vagrant ; sert aux téléchargements, coupée avant
#       les attaques par « lab isolate »)
#   1 : admin    (192.168.99.0/24, administration hors bande)
#   2 : socmgmt  (192.168.20.0/24, si la VM y est)
#   n : monitored (192.168.10.0/24, segment sans carte hôte, si la VM y est)
# =============================================================================
require_relative 'vagrant/lab_config'
require_relative 'vagrant/provider_vmware'
require_relative 'vagrant/provider_virtualbox'

Vagrant.require_version '>= 2.4.0', '< 2.5.0'

LAB = LabConfig.load(__dir__)
LAB_PUBKEY_FILE = File.join(__dir__, '.lab', 'ssh', 'id_ed25519.pub')
raise 'Clé SSH du laboratoire absente : lancez « lab init ».' unless File.exist?(LAB_PUBKEY_FILE)

LAB_PUBKEY = File.read(LAB_PUBKEY_FILE).strip

Vagrant.configure('2') do |config|
  config.vm.box_check_update = false
  # Par défaut, aucune VM ne voit le dépôt (.lab/secrets contient les mots de
  # passe et la clé de l'AC) : seul le contrôleur le monte, plus bas.
  config.vm.synced_folder '.', '/vagrant', disabled: true

  LAB[:vms].each do |vm|
    config.vm.define vm['name'] do |node|
      box = LAB[:boxes].fetch(vm['box'])
      node.vm.box = box['name']
      node.vm.box_version = box['version']
      node.vm.box_url = LabConfig.catalog_url(LAB[:store], box['name'])
      node.vm.hostname = vm['name']

      # Réseaux hôte-seulement configurés par Vagrant (adresse statique).
      nic_index = 1
      %w[admin socmgmt].each do |net|
        next unless vm['nics'][net]

        node.vm.network 'private_network', ip: vm['nics'][net], netmask: '255.255.255.0'
        nic_index += 1
      end

      # Réglages propres à chaque hyperviseur (dont la carte « monitored »).
      LabVmware.configure(node, vm, nic_index)
      LabVirtualbox.configure(node, vm, nic_index)

      # Autorise la clé SSH du laboratoire (utilisée par Ansible depuis le
      # contrôleur et par « lab run » depuis l'hôte).
      node.vm.provision 'lab-key', type: 'shell', privileged: false, inline: <<~SHELL
        install -d -m 700 ~/.ssh
        grep -qxF '#{LAB_PUBKEY}' ~/.ssh/authorized_keys 2>/dev/null || echo '#{LAB_PUBKEY}' >> ~/.ssh/authorized_keys
        chmod 600 ~/.ssh/authorized_keys
      SHELL

      next unless vm['name'] == 'controller'

      # Le contrôleur, et lui seul, voit le dépôt (/vagrant) et le magasin
      # d'artefacts (/lab-store, pour distribuer les paquets Splunk).
      node.vm.synced_folder '.', '/vagrant'
      node.vm.synced_folder LAB[:store], '/lab-store'
      # Environnement Ansible épinglé (voir scripts/controller/bootstrap.sh).
      node.vm.provision 'bootstrap', type: 'shell', path: 'scripts/controller/bootstrap.sh'
    end
  end
end
