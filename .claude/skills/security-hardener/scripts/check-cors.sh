#!/usr/bin/env bash
# Point 18 : CORS limité à tes domaines.
# Usage : bash scripts/check-cors.sh URL [chemin]
# API_PRIVATE=1 : un joker `*` devient une erreur (par défaut un avertissement).
SCRIPT_NAME=check-cors
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

TARGET=${1:?"usage : bash check-cors.sh URL [chemin]"}
P=${2:-/}
TARGET=${TARGET%/}
guard_target "$TARGET"
EVIL=https://evil.example

judge() { # libellé, en-têtes
  local label=$1 H=$2 acao acac
  acao=$(echo "$H" | hdr access-control-allow-origin)
  acac=$(echo "$H" | hdr access-control-allow-credentials | tr 'A-Z' 'a-z')
  if [ "$acao" = "$EVIL" ] || [ "$acao" = "null" ]; then
    if [ "$acac" = "true" ]; then
      fail "$label : l'origine étrangère est acceptée AVEC identifiants (Access-Control-Allow-Origin: $acao) : critique"
    else
      fail "$label : l'origine étrangère est acceptée (Access-Control-Allow-Origin: $acao)"
    fi
  elif [ "$acao" = "*" ]; then
    if [ "$acac" = "true" ] || [ "${API_PRIVATE:-0}" = "1" ]; then
      fail "$label : Access-Control-Allow-Origin: * sur une API privée ou avec identifiants"
    else
      warn "$label : Access-Control-Allow-Origin: * (acceptable seulement pour une API publique sans données privées)"
    fi
  elif [ -z "$acao" ]; then
    pass "$label : aucune autorisation CORS pour l'origine étrangère"
  else
    pass "$label : seule l'origine $acao est autorisée"
  fi
}

H=$(headers_of -H "Origin: $EVIL" "$TARGET$P")
[ -n "$H" ] || { fail "aucune réponse de $TARGET$P"; finish; }
judge "origine étrangère" "$H"

H=$(headers_of -H "Origin: null" "$TARGET$P")
judge "origine « null »" "$H"

H=$(headers_of -X OPTIONS -H "Origin: $EVIL" -H "Access-Control-Request-Method: DELETE" \
  -H "Access-Control-Request-Headers: authorization,content-type" "$TARGET$P")
judge "pré-requête (OPTIONS)" "$H"

finish
