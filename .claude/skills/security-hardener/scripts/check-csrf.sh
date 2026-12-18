#!/usr/bin/env bash
# Point 15 : une action qui modifie des données est refusée quand elle vient d'un autre site.
# Usage : COOKIE='sid=...' bash scripts/check-csrf.sh URL
# Variables : COOKIE (session valide, obligatoire pour un test concluant), METHOD (défaut POST),
#             DATA (corps, défaut 'x=1'), CT (Content-Type, défaut formulaire).
SCRIPT_NAME=check-csrf
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

URL=${1:?"usage : COOKIE='sid=...' bash check-csrf.sh URL"}
guard_target "$URL"
METHOD=${METHOD:-POST}
DATA=${DATA:-x=1}
CT=${CT:-application/x-www-form-urlencoded}

[ "$(code_of -X "$METHOD" -d "$DATA" "$URL")" = 404 ] && { skip "$URL n'existe pas (404)"; finish; }

if [ -z "${COOKIE:-}" ]; then
  skip "pas de COOKIE : sans session valide, le test n'est pas concluant (donne COOKIE='nom=valeur')"
  finish
fi

# Requête telle que l'enverrait un site pirate : cookie de la victime, Origin étrangère, aucun jeton CSRF.
c=$(code_of -X "$METHOD" -H "Cookie: $COOKIE" -H 'Origin: https://evil.example' \
  -H 'Referer: https://evil.example/piege.html' -H "Content-Type: $CT" -d "$DATA" "$URL")
case "$c" in
  200 | 201 | 202 | 204 | 301 | 302 | 303) fail "CSRF : $METHOD $URL accepté depuis une origine étrangère sans jeton (code $c)" ;;
  400 | 403 | 419) pass "CSRF : requête inter-sites refusée ($c)" ;;
  401) warn "CSRF : 401 reçu, la session fournie n'est pas valide : test non concluant" ;;
  *) warn "CSRF : code $c inattendu : à examiner" ;;
esac

# Une modification ne doit jamais être possible en GET
g=$(code_of -X GET -H "Cookie: $COOKIE" "$URL?$DATA")
case "$g" in
  200 | 201 | 204) warn "$URL répond $g en GET : vérifie qu'aucune modification n'est possible par GET" ;;
  *) pass "GET sur $URL : $g" ;;
esac

finish
