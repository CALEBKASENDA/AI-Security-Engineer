#!/usr/bin/env bash
# Point 25 : lance tous les contrôles génériques contre une application locale ou de test.
# Usage : bash scripts/run-all.sh URL
# Variables facultatives (valeurs par défaut entre parenthèses) :
#   LOGIN_PATH (/login)  INJ_PATH (/search)  INJ_PARAM (q)  ERR_ENDPOINT (/)  WEBHOOK_PATH (/webhook)
#   UPLOAD_PATH (/upload)  UPLOAD_FIELD (file)  CSRF_PATH (/api/profile)  ADMIN_ROUTES  COOKIE (session ordinaire)
#   OUT (fichier de résultats, défaut attack-results.txt)
# Ne remplace pas references/attack-playbook.md (prix, IDOR, jetons, courses critiques...).
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

TARGET=${1:?"usage : bash run-all.sh URL"}
TARGET=${TARGET%/}
guard_target "$TARGET"
OUT=${OUT:-attack-results.txt}
: > "$OUT"

TOTAL_FAIL=0
run() { # titre, commande...
  local title=$1 tmp
  shift
  tmp=$(mktemp)
  echo "=== $title ===" | tee -a "$OUT"
  "$@" > "$tmp" 2>&1
  cat "$tmp" | tee -a "$OUT"
  TOTAL_FAIL=$((TOTAL_FAIL + $(grep -c '^\(.\[[0-9;]*m\)\?\[FAIL\]' "$tmp" || true)))
  rm -f "$tmp"
  echo | tee -a "$OUT"
}

run "HTTPS et en-têtes (16, 17)" bash "$DIR/check-headers.sh" "$TARGET"
run "Fichiers exposés (23)" bash "$DIR/check-exposed-files.sh" "$TARGET"
run "CORS (18)" bash "$DIR/check-cors.sh" "$TARGET"
run "Cookies (14)" bash "$DIR/check-cookies.sh" "$TARGET${LOGIN_PATH:-/login}" -X POST -d 'email=probe%40example.test&password=wrong'
run "Erreurs bavardes (20)" env ERR_ENDPOINT="${ERR_ENDPOINT:-/}" bash "$DIR/check-errors.sh" "$TARGET"
run "Injections XSS et SQL (7, 8)" bash "$DIR/check-injection.sh" "$TARGET" "${INJ_PATH:-/search}" "${INJ_PARAM:-q}"
run "Routes protégées et admin (11, 13)" bash "$DIR/check-auth.sh" "$TARGET" ${ADMIN_ROUTES:+"$ADMIN_ROUTES"}
run "CSRF (15)" bash "$DIR/check-csrf.sh" "$TARGET${CSRF_PATH:-/api/profile}"
run "Webhook de paiement (5)" bash "$DIR/check-webhook.sh" "$TARGET${WEBHOOK_PATH:-/webhook}"
run "Envoi de fichiers (9)" bash "$DIR/check-upload.sh" "$TARGET${UPLOAD_PATH:-/upload}" "${UPLOAD_FIELD:-file}"
run "Limitation de requêtes (19)" bash "$DIR/check-rate-limit.sh" "$TARGET${LOGIN_PATH:-/login}" 30

echo "=== TOTAL ===" | tee -a "$OUT"
echo "FAIL : $TOTAL_FAIL (détails dans $OUT)" | tee -a "$OUT"
[ "$TOTAL_FAIL" -eq 0 ]
