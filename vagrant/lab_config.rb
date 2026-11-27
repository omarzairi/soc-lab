# =============================================================================
# vagrant/lab_config.rb : lecture de config/lab.yml et config/artifacts.tsv
# =============================================================================
# Le Vagrantfile ne contient AUCUNE adresse ni taille en dur : tout vient de
# ces deux fichiers, sources uniques de vérité du laboratoire.
# =============================================================================
require 'yaml'
require 'csv'

module LabConfig
  # Lots du cahier des charges : toujours actifs. Les lots d'extension
  # (response, deception, cti) ne s'activent que dans lab.yml (section lots).
  BASELINE_LOTS = %w[platform nids hids siem dashboards].freeze

  # Préfixes des adresses MAC fixes des cartes « segment » (réseau surveillé).
  # VMware impose la plage 00:50:56:00:00:00 – 00:50:56:3F:FF:FF pour les MAC
  # statiques ; VirtualBox utilise son préfixe 08:00:27.
  MAC_PREFIX = { 'vmware_desktop' => '00:50:56:3a:10:', 'virtualbox' => '0800273a10' }.freeze

  module_function

  # Charge la configuration pour le profil demandé (variable LAB_PROFILE).
  def load(root)
    lab = YAML.safe_load(File.read(File.join(root, 'config', 'lab.yml')))
    profile = ENV.fetch('LAB_PROFILE', 'lite')
    sizes = lab.fetch('profiles')[profile] or raise "Profil inconnu : #{profile} (lite, standard ou full)"
    lots = lab.fetch('lots', {})
    enabled = lab.fetch('vms').select { |_name, vm| BASELINE_LOTS.include?(vm['lot']) || lots[vm['lot']] }
    # Le contrôleur est défini en DERNIER : il configure toutes les autres VMs.
    ordered = enabled.to_a.partition { |name, _| name != 'controller' }.flatten(1)
    {
      profile: profile,
      vms: ordered.map { |name, vm| vm.merge('name' => name, 'size' => sizes.fetch(name)) },
      boxes: boxes(root),
      store: store_root
    }
  end

  # Images Vagrant épinglées dans artifacts.tsv : { 'ubuntu' => {name, version}, ... }.
  def boxes(root)
    rows = File.readlines(File.join(root, 'config', 'artifacts.tsv'), encoding: 'UTF-8')
               .reject { |line| line.strip.empty? || line.lstrip.start_with?('#') }
    table = CSV.parse(rows.join, col_sep: "\t", headers: true)
    table.select { |row| row['kind'] == 'box' }.each_with_object({}) do |row, acc|
      acc[row['key'].split('-').first] = { 'name' => row['name'], 'version' => row['version'] }
    end
  end

  # Racine du magasin d'artefacts (jamais C: par défaut sous Windows).
  def store_root
    ENV['LAB_STORE'] || (Gem.win_platform? ? 'D:/lab-store' : File.join(Dir.home, 'lab-store'))
  end

  # URL file:// du catalogue local d'une image (« lab/ubuntu-24.04 » → lab-ubuntu-24.04.json).
  def catalog_url(store, box_name)
    path = File.join(store, 'catalog', "#{box_name.tr('/', '-')}.json").tr('\\', '/').gsub(' ', '%20')
    path.start_with?('/') ? "file://#{path}" : "file:///#{path}"
  end

  # MAC fixe d'une carte segment : dernier octet de l'IP surveillée, ou « fe »
  # pour la carte d'écoute de la sonde (qui n'a pas d'adresse IP).
  def segment_mac(provider, monitored_value)
    suffix = monitored_value == 'capture' ? 'fe' : format('%02x', monitored_value.split('.').last.to_i)
    "#{MAC_PREFIX.fetch(provider)}#{suffix}"
  end
end
