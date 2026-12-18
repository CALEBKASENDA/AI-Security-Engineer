#!/usr/bin/env bash
# Point 19 : plafond de requêtes (connexion, inscription, mot de passe oublié, API).
# Usage : bash scripts/check-rate-limit.sh URL [nombre de requêtes, défaut 30, maximum 200]
# Variables : DATA (corps du POST, défaut : formulaire de connexion bidon), CT (Content-Type).
# Volume modéré et délibéré : ce n'est pas un test de charge.
SCRIPT_NAME=check-rate-limit
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

URL=${1:?"usage : bash check-rate-limit.sh URL [N]"}
N=${2:-30}
[ "$N" -gt 200 ] && N=200
guard_target "$URL"

DATA=${DATA:-'email=probe%40example.test&password=wrong-password'}
CT=${CT:-application/x-www-form-urlencoded}

first=0
last=000
for i in $(seq 1 "$N"); do
  last=$(code_of -X POST -H "Content-Type: $CT" -d "$DATA" "$URL")
  if [ "$last" = 429 ]; then first=$i; break; fi
  [ "$last" = 000 ] && { fail "le serveur ne répond plus à la requête n°$i"; finish; }
done

if [ "$first" -gt 0 ]; then
  pass "limitation active : 429 reçu à la requête n°$first sur $URL"
  ra=$(headers_of -X POST -H "Content-Type: $CT" -d "$DATA" "$URL" | hdr retry-after)
  [ -z "$ra" ] && warn "réponse 429 sans en-tête Retry-After"
else
  fail "aucune limitation : $N requêtes sur $URL sans un seul 429 (dernier code : $last)"
fi

finish
