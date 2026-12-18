#!/usr/bin/env bash
# Points 7 et 8 : réflexion XSS et erreurs SQL sur un paramètre.
# Usage : bash scripts/check-injection.sh URL CHEMIN PARAMETRE
#   ex. : bash scripts/check-injection.sh http://localhost:3000 /search q
# METHOD=POST envoie le paramètre dans un formulaire au lieu de la query string.
# Détection simple : un résultat PASS ne prouve pas l'absence de faille, il complète la revue du code.
SCRIPT_NAME=check-injection
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

TARGET=${1:?"usage : bash check-injection.sh URL CHEMIN PARAMETRE"}
P=${2:?"chemin manquant"}
PARAM=${3:?"nom du paramètre manquant"}
TARGET=${TARGET%/}
guard_target "$TARGET"
METHOD=${METHOD:-GET}

send() { # charge utile -> "corps\n__CT__type\n__CODE__code"
  if [ "$METHOD" = POST ]; then
    body_of -X POST --data-urlencode "$PARAM=$1" -w '\n__CT__%{content_type}\n__CODE__%{http_code}' "$TARGET$P"
  else
    body_of -G --data-urlencode "$PARAM=$1" -w '\n__CT__%{content_type}\n__CODE__%{http_code}' "$TARGET$P"
  fi
}
code_part() { printf '%s' "$1" | sed -nE 's/.*__CODE__([0-9]+).*/\1/p' | tail -1; }
ct_part() { printf '%s' "$1" | sed -nE 's/.*__CT__([^_]*).*/\1/p' | tail -1; }

base=$(send "test")
base_code=$(code_part "$base")
[ "$base_code" = 404 ] && { skip "$TARGET$P renvoie 404 : donne un chemin existant"; finish; }

SQLERR='SQLSTATE|SQL syntax|syntax error at or near|unterminated quoted|ORA-[0-9]{4,5}|mysqli?_|sqlite3?\.|psycopg|PG::|SequelizeDatabaseError|PDOException|ODBC|Unclosed quotation mark'

# XSS : la charge doit ressortir échappée, jamais telle quelle dans du HTML
for payload in '"><svg onload=alert(7331)>' '<script>alert(7331)</script>' "'><img src=x onerror=alert(7331)>"; do
  out=$(send "$payload")
  ct=$(ct_part "$out")
  if printf '%s' "$out" | grep -qF -- "$payload"; then
    if printf '%s' "$ct" | grep -qi 'html'; then
      fail "XSS : la charge $payload est renvoyée telle quelle dans du HTML ($P?$PARAM=)"
    else
      warn "la charge est réfléchie telle quelle dans une réponse de type « $ct » : sans danger si ce n'est jamais interprété comme du HTML"
    fi
  else
    pass "XSS : charge neutralisée ou non réfléchie ($payload)"
  fi
done

# SQL : une apostrophe ne doit ni provoquer d'erreur SQL ni de 500
for payload in "'" '"' "' OR '1'='1' -- " "1; SELECT 1--"; do
  out=$(send "$payload")
  code=$(code_part "$out")
  if printf '%s' "$out" | grep -qE "$SQLERR"; then
    fail "SQL : la charge « $payload » provoque une erreur SQL visible (requête construite par concaténation ?)"
  elif [ "$code" = 500 ] && [ "$base_code" != 500 ]; then
    fail "SQL : la charge « $payload » provoque une erreur 500 alors que la valeur normale passe (injection probable)"
  else
    pass "SQL : « $payload » traitée sans erreur (code $code)"
  fi
done

finish
