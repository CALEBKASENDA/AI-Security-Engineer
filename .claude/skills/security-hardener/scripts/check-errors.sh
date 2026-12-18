#!/usr/bin/env bash
# Point 20 : pas de détails techniques dans les erreurs, pas de méthode TRACE.
# Usage : bash scripts/check-errors.sh URL
# Variable ERR_ENDPOINT : route qui reçoit du JSON (défaut /), pour provoquer une erreur d'analyse.
SCRIPT_NAME=check-errors
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

TARGET=${1:?"usage : bash check-errors.sh URL"}
TARGET=${TARGET%/}
guard_target "$TARGET"
EP=${ERR_ENDPOINT:-/}

LEAK='Traceback \(most recent|stack ?trace|^[[:space:]]+at .+\(.+:[0-9]+(:[0-9]+)?\)|node_modules|SQLSTATE|syntax error at or near|ORA-[0-9]{4,5}|You have an error in your SQL|Fatal error|on line [0-9]+|Werkzeug|/var/www/|/home/[a-z]|/usr/src/|DEBUG ?= ?True|Whitelabel Error Page|Exception in thread|Unhandled (Runtime )?Exception'

probe() { # libellé, options curl...
  local label=$1 out
  shift
  out=$(body_of "$@" -w '\n__CODE__%{http_code}')
  local code=${out##*__CODE__}
  local body=${out%__CODE__*}
  local hit
  hit=$(printf '%s' "$body" | grep -oE "$LEAK" | head -1 || true)
  if [ -n "$hit" ]; then
    fail "$label : la réponse ($code) révèle des détails techniques (motif détecté : ${hit:0:40})"
  else
    pass "$label : réponse $code sans détail technique"
  fi
}

probe "JSON cassé sur $EP" -X POST -H 'Content-Type: application/json' -d '{"a":' "$TARGET$EP"
probe "JSON profondément imbriqué sur $EP" -X POST -H 'Content-Type: application/json' -d '[[[[[[[[[[[[[[[[[[[[' "$TARGET$EP"
probe "chemin piégé" --path-as-is "$TARGET/__err_${RANDOM}/..%2f..%2fetc%2fpasswd"
probe "caractères invalides dans l'URL" --path-as-is "$TARGET/%FF%FE%00"
probe "requête très longue" "$TARGET/?x=$(printf 'A%.0s' $(seq 1 3000))"

tc=$(code_of -X TRACE "$TARGET/")
if [ "$tc" = 200 ]; then fail "la méthode TRACE répond 200 (à désactiver)"; else pass "TRACE refusée ($tc)"; fi

finish
