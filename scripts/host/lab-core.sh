#!/usr/bin/env bash
# =============================================================================
# lab-core.sh : cycle de vie du laboratoire (hôte Linux)
# =============================================================================
# Équivalent Bash de Lab.psm1. « Sourcé » par lab.sh (nécessite store.sh).
# L'état local vit dans .lab/ (ignoré par Git : il contient la clé privée).
# =============================================================================

LAB_CONTROLLER_ADMIN_IP=192.168.99.5

# Vérifie l'hôte ; affiche chaque erreur et renvoie 1 s'il y en a.
lab_check_prereqs() {
  local rc=0 version
  if ! command -v vagrant >/dev/null; then
    echo "  ERREUR    Vagrant introuvable : voir docs/fr/installation-hote.md"; return 1
  fi
  version=$(vagrant --version | tr -dc '0-9.')
  [[ "$version" == 2.4.* ]] || { echo "  ERREUR    Vagrant $version détecté, 2.4.x attendu"; rc=1; }

  # Collision : une carte non virtuelle déjà dans 192.168.10/20/99.
  if command -v ip >/dev/null; then
    while read -r iface addr; do
      case "$iface" in vboxnet*|vmnet*) continue ;; esac
      echo "  ERREUR    Le réseau du laboratoire est déjà utilisé par « $iface » ($addr)"; rc=1
    done < <(ip -o -4 addr show | awk '{print $2, $4}' | grep -E ' 192\.168\.(10|20|99)\.' || true)
  fi
  return "$rc"
}

# Fournisseur : VirtualBox recommandé sous Linux, sinon VMware + utilitaire.
lab_detect_provider() {
  if command -v VBoxManage >/dev/null; then echo virtualbox
  elif vagrant plugin list 2>/dev/null | grep -q vagrant-vmware-desktop; then echo vmware_desktop
  fi
}

# Crée .lab/ : clé SSH (SEULEMENT si absente) et fournisseur détecté.
lab_init() {
  local repo="$1" state="$1/.lab" provider
  echo "Vérification de l'hôte :"
  lab_check_prereqs || return 1
  echo "  OK        prérequis"
  mkdir -p "$state/ssh"
  # Secrets écrits par le contrôleur (mots de passe, jetons, clé de l'AC).
  mkdir -p "$state/secrets" && chmod 700 "$state/secrets"
  if [[ -f "$state/ssh/id_ed25519" ]]; then
    echo "  OK        clé SSH du laboratoire déjà présente (conservée)"
  else
    ssh-keygen -q -t ed25519 -N "" -C soc-lab -f "$state/ssh/id_ed25519"
    echo "  CRÉÉ      clé SSH du laboratoire"
  fi
  chmod 600 "$state/ssh/id_ed25519"
  provider=$(lab_detect_provider)
  [[ -n "$provider" ]] || { echo "  ERREUR    aucun hyperviseur pris en charge détecté"; return 1; }
  echo "$provider" > "$state/provider"
  echo "  OK        fournisseur : $provider"
}

# Lance Vagrant dans le dépôt avec le profil et le fournisseur du laboratoire.
lab_vagrant() {
  local repo="$1"; shift
  [[ -f "$repo/.lab/provider" ]] || { echo "Laboratoire non initialisé : lancez « lab init »."; return 1; }
  LAB_PROFILE=$(cat "$repo/.lab/profile" 2>/dev/null || echo lite)
  VAGRANT_DEFAULT_PROVIDER=$(cat "$repo/.lab/provider")
  export LAB_PROFILE VAGRANT_DEFAULT_PROVIDER
  (cd "$repo" && vagrant "$@")
}

# Associe chaque VM de config/lab.yml à son image (« kali ubuntu »…), une
# paire par ligne. Lecture sans bibliothèque YAML : lab.yml garde donc le
# format « une clé par ligne » dans la section vms.
lab_vm_boxes() {
  awk '
    /^vms:[[:space:]]*$/ { in_vms = 1; next }
    in_vms && /^[^[:space:]#]/ { exit }
    in_vms && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { vm = $1; sub(":", "", vm); next }
    in_vms && vm != "" && /^    box:/ { print vm, $2 }
  ' "$1"
}

# Clés des images nécessaires aux VMs demandées (liste séparée par des
# virgules ; vide = toutes), pour l'hyperviseur courant uniquement.
lab_required_box_keys() {
  local repo="$1" artifacts="$2" only="$3" provider types
  provider=$(cat "$repo/.lab/provider")
  types=$(lab_vm_boxes "$repo/config/lab.yml" |
          awk -v only=",$only," 'only == ",," || index(only, "," $1 ",") { print $2 }' | sort -u | paste -sd,)
  lab_read_artifacts "$artifacts" |
    awk -F'\t' -v p="$provider" -v t=",$types," '
      $2 == "box" && $5 == p { split($1, k, "-"); if (index(t, "," k[1] ",")) print $1 }' | paste -sd,
}

# Crée/démarre les VMs ; refuse si une image nécessaire manque ou est corrompue.
lab_up() {
  local repo="$1" size_profile="$2" only="$3" artifacts="$4" keys store
  [[ -f "$repo/.lab/provider" ]] || { echo "Laboratoire non initialisé : lancez « lab init »."; return 1; }
  store="$(lab_store_root)"
  echo "Vérification des images nécessaires :"
  keys=$(lab_required_box_keys "$repo" "$artifacts" "$only")
  if [[ -z "$keys" ]] || ! lab_store_verify "$store" "$artifacts" "$keys"; then
    echo "ERREUR : magasin d'artefacts incomplet : lancez « lab store fetch »."
    return 1
  fi
  # Catalogues réécrits : ils contiennent le chemin absolu du magasin.
  lab_write_catalogs "$store" "$artifacts" > /dev/null
  mkdir -p "$repo/.lab"
  [[ -n "$size_profile" ]] && echo "$size_profile" > "$repo/.lab/profile"
  # Liste des VMs actives pour Ansible (--limit) ; « all » = toutes.
  echo "${only:-all}" > "$repo/.lab/active-vms"
  # shellcheck disable=SC2086  # découpage volontaire de la liste des VMs
  lab_vagrant "$repo" up ${only//,/ }
}

# Exécute lab-run sur le contrôleur par SSH (réseau d'administration).
lab_remote() {
  local repo="$1"; shift
  local ssh_dir="$repo/.lab/ssh" quoted=()
  for arg in "$@"; do quoted+=("$(printf '%q' "$arg")"); done
  ssh -i "$ssh_dir/id_ed25519" -o "UserKnownHostsFile=$ssh_dir/known_hosts" \
      -o StrictHostKeyChecking=accept-new "vagrant@$LAB_CONTROLLER_ADMIN_IP" \
      /opt/lab/bin/lab-run "${quoted[@]}"
}

# VMs démarrées par « lab up --only » (vide = toutes).
lab_active_vms() {
  local value
  value=$(tr -d '[:space:]' < "$1/.lab/active-vms" 2>/dev/null || true)
  [[ -z "$value" || "$value" == all ]] && return 0
  tr ',' ' ' <<< "$value"
}

# VMs réellement démarrées selon Vagrant, séparées par des virgules.
lab_running_vms() {
  lab_vagrant "$1" status --machine-readable     | awk -F, '$3 == "state" && $4 == "running" { print $2 }' | paste -sd, -
}

# « lab attack » : isolement → instantané → preuve d'isolement → campagne.
# Le périmètre est l'ensemble des VMs RÉELLEMENT démarrées (et non la
# dernière liste « lab up --only ») : une VM démarrée hors de la liste ne
# serait sinon ni isolée ni vérifiée. La preuve est faite après l'instantané,
# pour être fraîche quand la campagne démarre. Le lanceur sur le contrôleur
# revérifie la preuve avant chaque scénario.
lab_attack() {
  local repo="$1"; shift
  local vms vm list=() vm_list=()
  vms=$(lab_running_vms "$repo")
  [[ -n "$vms" ]] || { echo "Aucune VM démarrée : aucune attaque n'est lancée."; return 1; }
  echo "$vms" > "$repo/.lab/active-vms"
  IFS=, read -ra vm_list <<< "$vms"
  echo "== 1/4 Isolement du laboratoire ($vms)"
  lab_remote "$repo" isolate.yml || return 1
  echo '== 2/4 Instantané préalable (pre-attack)'
  for vm in "${vm_list[@]}"; do
    lab_vagrant "$repo" snapshot save --force "$vm" pre-attack || return 1
    list+=("\"$vm\"")
  done
  mkdir -p "$repo/.lab/snapshots"
  local joined; joined=$(IFS=,; echo "${list[*]}")
  printf '{
  "name": "pre-attack",
  "created": "%s",
  "vms": [%s]
}
'     "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${joined//,/, }" > "$repo/.lab/snapshots/pre-attack.json"
  echo "== 3/4 Preuve d'isolement"
  if ! lab_remote "$repo" verify/isolation.yml; then
    echo "Isolement non vérifié : aucune attaque n'est lancée."; return 1
  fi
  echo "== 4/4 Campagne d'attaque"
  lab_remote "$repo" --attack "$@"
}

# « lab creds » : identifiants des interfaces web (générés par Ansible).
# Noms d'utilisateur : voir ansible/inventory/group_vars/all/soc.yml.
lab_creds() {
  local secrets="$1/.lab/secrets" suffix='.Aa9' name url user file password
  while read -r name url user file; do
    if [[ -f "$secrets/$file" ]]; then password="$(cut -d' ' -f1 < "$secrets/$file")$suffix"
    else password='(pas encore généré)'; fi
    printf '%-8s %-28s %-20s %s\n' "$name" "$url" "$user" "$password"
  done <<'TABLE'
Splunk https://192.168.20.30:8000 admin splunk_admin
Grafana https://192.168.20.40:3000 admin grafana_admin
IRIS https://192.168.20.50 administrator iris_admin
MISP https://192.168.20.60 admin@soc-lab.local misp_admin
TABLE
  [[ -f "$secrets/pki/ca.crt" ]] && printf '\nAC du laboratoire : %s\n' "$secrets/pki/ca.crt"
  return 0
}
