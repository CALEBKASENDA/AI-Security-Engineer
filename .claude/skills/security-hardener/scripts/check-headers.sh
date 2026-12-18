#!/usr/bin/env bash
# Points 16 et 17 : redirection HTTP -> HTTPS et en-têtes de sécurité.
# Usage : bash scripts/check-headers.sh URL [chemin]
SCRIPT_NAME=check-headers
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

TARGET=${1:?"usage : bash check-headers.sh URL [chemin]"}
PATHP=${2:-/}
TARGET=${TARGET%/}
guard_target "$TARGET"

H=$(headers_of "$TARGET$PATHP")
[ -n "$H" ] || { fail "aucune réponse de $TARGET$PATHP"; finish; }

local_http=0
if [ "$(scheme_of "$TARGET")" = http ] && is_local "$(host_of "$TARGET")"; then local_http=1; fi

csp=$(echo "$H" | hdr content-security-policy)
if [ -z "$csp" ]; then
  fail "Content-Security-Policy absente"
elif echo "$csp" | grep -qE "unsafe-eval|unsafe-inline|(^|[ ;])\*([ ;]|$)"; then
  warn "Content-Security-Policy présente mais permissive (unsafe-* ou joker) : $csp"
else
  pass "Content-Security-Policy présente"
fi

hsts=$(echo "$H" | hdr strict-transport-security)
if [ -n "$hsts" ]; then
  age=$(echo "$hsts" | sed -nE 's/.*max-age=([0-9]+).*/\1/p')
  if [ -n "$age" ] && [ "$age" -ge 15552000 ]; then
    pass "Strict-Transport-Security présent (max-age=$age)"
  else
    warn "Strict-Transport-Security trop court ou illisible : $hsts (viser 31536000)"
  fi
elif [ "$local_http" -eq 1 ]; then
  skip "Strict-Transport-Security non vérifiable en HTTP local : à contrôler en HTTPS (point 17)"
else
  fail "Strict-Transport-Security absent"
fi

if echo "$H" | hdr x-content-type-options | grep -qi nosniff; then
  pass "X-Content-Type-Options: nosniff"
else
  fail "X-Content-Type-Options: nosniff absent"
fi

xfo=$(echo "$H" | hdr x-frame-options)
if echo "$xfo" | grep -qiE 'deny|sameorigin' || echo "$csp" | grep -qi 'frame-ancestors'; then
  pass "Protection contre l'inclusion en cadre (X-Frame-Options ou frame-ancestors)"
else
  fail "X-Frame-Options / frame-ancestors absent"
fi

if [ -n "$(echo "$H" | hdr referrer-policy)" ]; then
  pass "Referrer-Policy présent"
else
  fail "Referrer-Policy absent"
fi

xpb=$(echo "$H" | hdr x-powered-by)
[ -n "$xpb" ] && warn "X-Powered-By révèle la technologie : $xpb (à supprimer)"
srv=$(echo "$H" | hdr server)
if echo "$srv" | grep -qE '/[0-9]'; then warn "Server révèle une version : $srv"; fi

# Redirection HTTP -> HTTPS
if [ "$(scheme_of "$TARGET")" = https ]; then
  hu="http://${TARGET#https://}$PATHP"
  c=$(code_of "$hu")
  loc=$(headers_of "$hu" | hdr location)
  case "$c" in
    301 | 302 | 307 | 308)
      if echo "$loc" | grep -qi '^https://'; then pass "HTTP redirige vers HTTPS ($c)"; else fail "HTTP redirige ($c) mais pas vers HTTPS : $loc"; fi ;;
    000) warn "le port 80 ne répond pas : ajoute une redirection pour ceux qui tapent http://" ;;
    *) fail "HTTP ne redirige pas vers HTTPS (code $c)" ;;
  esac
elif [ "$local_http" -eq 1 ]; then
  skip "redirection HTTPS non testable sur un HTTP local : à vérifier sur le staging (point 16)"
else
  fail "la cible est servie en HTTP (non local)"
fi

finish
