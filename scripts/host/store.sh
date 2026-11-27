#!/usr/bin/env bash
# =============================================================================
# store.sh : magasin d'artefacts du laboratoire (hôte Linux)
# =============================================================================
# Équivalent Bash de Store.psm1 (mêmes fonctions, mêmes messages).
# Le magasin contient les images Vagrant (.box) et les paquets Splunk (.deb),
# épinglés avec leurs sommes de contrôle dans config/artifacts.tsv.
# Ce fichier est « sourcé » par lab.sh ; il ne s'exécute pas seul.
# =============================================================================

# Racine du magasin : $LAB_STORE, sinon ~/lab-store.
lab_store_root() { printf '%s\n' "${LAB_STORE:-$HOME/lab-store}"; }

# Lignes utiles de artifacts.tsv : sans commentaires, lignes vides ni en-tête.
lab_read_artifacts() {
  grep -v -E '^[[:space:]]*(#|$)' "$1" | tail -n +2
}

# Affiche ok | bad | missing pour un fichier, un algorithme et une somme attendue.
lab_artifact_status() {
  local path="$1" algo="$2" expected="$3" actual
  [[ -f "$path" ]] || { echo missing; return; }
  actual=$("${algo}sum" "$path" | cut -d' ' -f1)
  if [[ "${actual,,}" == "${expected,,}" ]]; then echo ok; else echo bad; fi
}

# Vérifie les artefacts (tous, ou seulement les clés listées en 3e argument,
# séparées par des virgules). Code de retour 0 seulement si tout est intact.
lab_store_verify() {
  local store="$1" tsv="$2" keys="${3:-}" rc=0 key kind name version provider relpath algo checksum url status
  while IFS=$'\t' read -r key kind name version provider relpath algo checksum url; do
    [[ -z "$keys" || ",$keys," == *",$key,"* ]] || continue
    status=$(lab_artifact_status "$store/$relpath" "$algo" "$checksum")
    case "$status" in
      ok) printf '  OK        %s\n' "$key" ;;
      bad) printf '  CORROMPU  %s  (%s)\n' "$key" "$store/$relpath"; rc=1 ;;
      missing) printf '  MANQUANT  %s\n' "$key"; rc=1 ;;
    esac
  done < <(lab_read_artifacts "$tsv")
  return "$rc"
}

# Encode un chemin absolu en URL file:// (espaces, accents → %XX).
lab_file_url() {
  local LC_ALL=C s="$1" out="" c i
  for (( i = 0; i < ${#s}; i++ )); do
    c="${s:i:1}"
    case "$c" in
      [a-zA-Z0-9/._~-]) out+="$c" ;;
      *) out+=$(printf '%%%02X' "'$c") ;;
    esac
  done
  printf 'file://%s' "$out"
}

# Écrit un catalogue Vagrant par image : <magasin>/catalog/<nom avec / → ->.json.
lab_write_catalogs() {
  local store="$1" tsv="$2" name version file first_v first_p
  mkdir -p "$store/catalog"
  while read -r name; do
    file="$store/catalog/${name//\//-}.json"
    {
      printf '{\n  "name": "%s",\n  "versions": [' "$name"
      first_v=1
      while read -r version; do
        [[ $first_v -eq 1 ]] || printf ','
        first_v=0
        printf '\n    {\n      "version": "%s",\n      "providers": [' "$version"
        first_p=1
        while IFS=$'\t' read -r _ kind n v provider relpath algo checksum _; do
          [[ "$kind" == box && "$n" == "$name" && "$v" == "$version" ]] || continue
          [[ $first_p -eq 1 ]] || printf ','
          first_p=0
          printf '\n        {"name": "%s", "architecture": "amd64", "default_architecture": true, ' "$provider"
          printf '"url": "%s", "checksum_type": "%s", "checksum": "%s"}' \
            "$(lab_file_url "$(realpath -m "$store/$relpath")")" "$algo" "$checksum"
        done < <(lab_read_artifacts "$tsv")
        printf '\n      ]\n    }'
      done < <(lab_read_artifacts "$tsv" | awk -F'\t' -v n="$name" '$2 == "box" && $3 == n { print $4 }' | sort -u)
      printf '\n  ]\n}\n'
    } > "$file"
    printf '  catalogue %s\n' "$file"
  done < <(lab_read_artifacts "$tsv" | awk -F'\t' '$2 == "box" { print $3 }' | sort -u)
}

# Télécharge les artefacts manquants/corrompus (reprise avec curl -C -).
lab_store_fetch() {
  local store="$1" tsv="$2" rc=0 key kind name version provider relpath algo checksum url dest status
  while IFS=$'\t' read -r key kind name version provider relpath algo checksum url; do
    dest="$store/$relpath"
    status=$(lab_artifact_status "$dest" "$algo" "$checksum")
    if [[ "$status" == ok ]]; then printf '  OK        %s\n' "$key"; continue; fi
    mkdir -p "$(dirname "$dest")"
    printf '  TÉLÉCHARGEMENT %s\n' "$key"
    curl -L --fail --retry 5 --retry-delay 5 --progress-bar -C - -o "$dest" "$url" || true
    status=$(lab_artifact_status "$dest" "$algo" "$checksum")
    if [[ "$status" == bad ]]; then
      # Fichier complet mais faux : nouveau téléchargement depuis zéro.
      rm -f "$dest"
      curl -L --fail --retry 5 --retry-delay 5 --progress-bar -o "$dest" "$url" || true
      status=$(lab_artifact_status "$dest" "$algo" "$checksum")
    fi
    if [[ "$status" != ok ]]; then
      printf '  ÉCHEC     %s : téléchargement impossible ou somme de contrôle fausse.\n' "$key"
      printf '            Si la source a disparu (HCP Vagrant fermé), importez le magasin\n'
      printf '            depuis un autre PC : lab store import <dossier>\n'
      rc=1
    fi
  done < <(lab_read_artifacts "$tsv")
  lab_write_catalogs "$store" "$tsv"
  return "$rc"
}

# Copie chaque artefact épinglé d'un magasin vers un autre (même arborescence).
lab_copy_artifacts() {
  local from="$1" to="$2" tsv="$3" key kind name version provider relpath algo checksum url
  while IFS=$'\t' read -r key kind name version provider relpath algo checksum url; do
    if [[ ! -f "$from/$relpath" ]]; then printf '  ABSENT    %s\n' "$key"; continue; fi
    if [[ $(lab_artifact_status "$to/$relpath" "$algo" "$checksum") == ok ]]; then
      printf '  DÉJÀ LÀ   %s\n' "$key"; continue
    fi
    mkdir -p "$(dirname "$to/$relpath")"
    cp -f "$from/$relpath" "$to/$relpath"
    printf '  COPIÉ     %s\n' "$key"
  done < <(lab_read_artifacts "$tsv")
}

lab_store_export() { lab_copy_artifacts "$1" "$2" "$3" && lab_store_verify "$2" "$3"; }

lab_store_import() {
  local source="$1" store="$2" tsv="$3" rc=0
  lab_copy_artifacts "$source" "$store" "$tsv"
  lab_store_verify "$store" "$tsv" || rc=1
  # Les catalogues contiennent des chemins absolus propres à CE PC.
  lab_write_catalogs "$store" "$tsv"
  return "$rc"
}
