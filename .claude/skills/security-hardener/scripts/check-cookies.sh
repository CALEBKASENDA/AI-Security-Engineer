#!/usr/bin/env bash
# Point 14 : cookies de session sécurisés (HttpOnly, Secure, SameSite).
# Usage : bash scripts/check-cookies.sh URL [options curl]
# Donne une route qui ouvre une session, p. ex. :
#   bash scripts/check-cookies.sh http://localhost:3000/login -X POST -d 'email=a@test.fr&password=x'
SCRIPT_NAME=check-cookies
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

URL=${1:?"usage : bash check-cookies.sh URL [options curl]"}
shift
guard_target "$URL"

H=$(headers_of "$@" "$URL")
cookies=$(printf '%s\n' "$H" | grep -i '^set-cookie:' || true)
if [ -z "$cookies" ]; then
  skip "aucun Set-Cookie reçu de $URL : indique une route qui ouvre une session (connexion) avec les options curl adaptées"
  finish
fi

local_http=0
if [ "$(scheme_of "$URL")" = http ] && is_local "$(host_of "$URL")"; then local_http=1; fi

while IFS= read -r line; do
  name=$(printf '%s' "$line" | sed -E 's/^[^:]*:[[:space:]]*([^=;]+)=.*/\1/')
  low=$(printf '%s' "$line" | tr 'A-Z' 'a-z')
  is_csrf=0
  case "$(printf '%s' "$name" | tr 'A-Z' 'a-z')" in *csrf* | *xsrf*) is_csrf=1 ;; esac

  if printf '%s' "$low" | grep -q 'httponly'; then
    pass "cookie $name : HttpOnly présent"
  elif [ "$is_csrf" -eq 1 ]; then
    warn "cookie $name : pas HttpOnly (toléré pour un cookie CSRF lu par le JavaScript)"
  else
    fail "cookie $name : HttpOnly absent (volable par un script injecté)"
  fi

  if printf '%s' "$low" | grep -qE '(^|;)[[:space:]]*secure'; then
    pass "cookie $name : Secure présent"
  elif [ "$local_http" -eq 1 ]; then
    warn "cookie $name : Secure absent (en HTTP local c'est normal, mais il doit être posé en production)"
  else
    fail "cookie $name : Secure absent (transmis en clair en HTTP)"
  fi

  ss=$(printf '%s' "$low" | sed -nE 's/.*samesite=([a-z]+).*/\1/p')
  case "$ss" in
    lax | strict) pass "cookie $name : SameSite=$ss" ;;
    none)
      if printf '%s' "$low" | grep -qE '(^|;)[[:space:]]*secure'; then
        warn "cookie $name : SameSite=None (nécessaire seulement pour un usage inter-sites)"
      else
        fail "cookie $name : SameSite=None sans Secure"
      fi ;;
    *) warn "cookie $name : SameSite non précisé (défaut du navigateur) : pose SameSite=Lax" ;;
  esac
done <<< "$cookies"

finish
