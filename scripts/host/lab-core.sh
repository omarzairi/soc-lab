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

# Crée/démarre les VMs ; refuse si le magasin d'artefacts est incomplet.
lab_up() {
  local repo="$1" size_profile="$2" only="$3" artifacts="$4"
  echo "Vérification du magasin d'artefacts :"
  if ! lab_store_verify "$(lab_store_root)" "$artifacts"; then
    echo "ERREUR : magasin d'artefacts incomplet : lancez « lab store fetch »."
    return 1
  fi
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
