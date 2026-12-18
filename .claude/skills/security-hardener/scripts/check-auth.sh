#!/usr/bin/env bash
# Points 11 et 13 : routes protégées et routes admin.
# Usage : bash scripts/check-auth.sh URL [routes séparées par des virgules]
# Variable COOKIE='nom=valeur' : session d'un utilisateur ORDINAIRE (non admin). Si elle est fournie,
# les routes doivent aussi refuser cet utilisateur (403).
# Seulement des requêtes GET : les attaques qui modifient des données sont dans references/attack-playbook.md.
SCRIPT_NAME=check-auth
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

TARGET=${1:?"usage : bash check-auth.sh URL [routes]"}
TARGET=${TARGET%/}
guard_target "$TARGET"
ROUTES=${2:-/admin,/admin/,/admin/users,/api/admin,/api/admin/users,/debug,/api/debug}

judge() { # libellé de contexte, route, code, location
  case "$3" in
    200 | 201 | 204) fail "$1 : $2 accessible (code $3)" ;;
    401 | 403 | 405) pass "$1 : $2 refusée ($3)" ;;
    301 | 302 | 303 | 307 | 308)
      if echo "$4" | grep -qiE 'login|signin|sign-in|auth|connexion'; then pass "$1 : $2 redirige vers la connexion"; else warn "$1 : $2 redirige ($3) vers $4 : vérifier"; fi ;;
    404) skip "$1 : $2 n'existe pas (404)" ;;
    000) warn "$1 : $2 sans réponse" ;;
    5??) warn "$1 : $2 renvoie une erreur serveur ($3)" ;;
    *) warn "$1 : $2 renvoie $3 : vérifier" ;;
  esac
}

IFS=',' read -r -a LIST <<< "$ROUTES"
for r in "${LIST[@]}"; do
  H=$(headers_of "$TARGET$r")
  code=$(printf '%s\n' "$H" | head -1 | awk '{print $2}')
  judge "sans connexion" "$r" "${code:-000}" "$(echo "$H" | hdr location)"
done

if [ -n "${COOKIE:-}" ]; then
  for r in "${LIST[@]}"; do
    H=$(headers_of -H "Cookie: $COOKIE" "$TARGET$r")
    code=$(printf '%s\n' "$H" | head -1 | awk '{print $2}')
    judge "utilisateur ordinaire" "$r" "${code:-000}" "$(echo "$H" | hdr location)"
  done
else
  info "définis COOKIE='nom=valeur' (session d'un utilisateur ordinaire) pour tester aussi le refus 403"
fi

finish
