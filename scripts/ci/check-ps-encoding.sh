#!/usr/bin/env bash
# Vérifie l'encodage des scripts Windows suivis par Git.
#
# Pourquoi : Windows PowerShell 5.1 (celui livré avec Windows) lit un script
# SANS « BOM » UTF-8 comme du Windows-1252 : les accents des messages français
# deviennent illisibles (« tÃ©lÃ©charge »). Et cmd.exe interprète mal les
# accents UTF-8 dans un .cmd.
# Règles :
#   - *.ps1 / *.psm1 contenant un caractère non ASCII : BOM UTF-8 obligatoire ;
#   - *.cmd : ASCII uniquement.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

status=0
# Classe de caractères « tout octet ≥ 0x80 » (donc non ASCII), en locale C.
non_ascii="$(printf '[\x80-\xff]')"
while IFS= read -r -d '' file; do
  if LC_ALL=C grep -q "$non_ascii" "$file"; then
    case "$file" in
      *.cmd)
        echo "ERREUR : $file contient des caractères non ASCII (interdit dans un .cmd)" >&2
        status=1 ;;
      *)
        if [[ "$(head -c 3 "$file" | od -An -tx1 | tr -d ' ')" != "efbbbf" ]]; then
          echo "ERREUR : $file contient des accents mais n'a pas de BOM UTF-8" >&2
          status=1
        fi ;;
    esac
  fi
done < <(git ls-files -z -- '*.ps1' '*.psm1' '*.cmd')

[[ $status -eq 0 ]] && echo "OK : encodage des scripts Windows conforme."
exit "$status"
