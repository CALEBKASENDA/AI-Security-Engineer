#!/usr/bin/env bash
# Points 1 à 3 : secrets dans le code et dans tout l'historique Git.
# Usage : bash scripts/scan-secrets.sh [dossier]
# Utilise gitleaks s'il est installé, puis le scanner intégré (secret_scan.py, Python 3 sans dépendance).
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${1:-.}
status=0

if command -v gitleaks > /dev/null 2>&1; then
  echo "== gitleaks (historique complet, valeurs masquées) =="
  gitleaks detect --source "$ROOT" --log-opts="--all" --redact --no-banner || status=1
elif command -v trufflehog > /dev/null 2>&1; then
  echo "== trufflehog (historique Git) =="
  trufflehog git "file://$(cd "$ROOT" && pwd)" --no-update || status=1
else
  echo "(gitleaks/trufflehog non installés : scanner intégré uniquement. Conseillé : https://github.com/gitleaks/gitleaks)"
fi

if command -v python3 > /dev/null 2>&1; then
  python3 -I "$DIR/secret_scan.py" "$ROOT" || status=1
else
  echo "python3 introuvable : installe-le ou gitleaks pour scanner." >&2
  status=2
fi
exit "$status"
