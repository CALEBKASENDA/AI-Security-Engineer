#!/usr/bin/env bash
# Point 23 : fichiers et pages qui ne devraient pas être accessibles.
# Usage : bash scripts/check-exposed-files.sh URL
SCRIPT_NAME=check-exposed-files
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

TARGET=${1:?"usage : bash check-exposed-files.sh URL"}
TARGET=${TARGET%/}
guard_target "$TARGET"

# Page de référence pour repérer les sites qui répondent 200 à tout (application monopage).
rnd="/__nope_${RANDOM}${RANDOM}"
base_code=$(code_of "$TARGET$rnd")
base_sum=$(body_of "$TARGET$rnd" | cksum)

# Fichiers sensibles : leur présence est une faille (FAIL).
CRIT=".env .env.local .env.production .env.development .env.backup .env.example.bak .git/config .git/HEAD
backup.zip backup.sql backup.tar.gz db.sql dump.sql database.sql site.zip www.zip app.zip .htpasswd .DS_Store
phpinfo.php info.php test.php debug.php config.php.bak wp-config.php.bak id_rsa id_rsa.pub .npmrc .dockerenv
docker-compose.yml Dockerfile package.json.bak composer.json.bak storage/logs/laravel.log npm-debug.log yarn-error.log"
# Pages d'administration ou de documentation : à protéger ou à fermer (WARN, à confirmer).
PANELS="admin phpmyadmin/ adminer.php swagger swagger-ui/ swagger.json openapi.json api-docs docs redoc graphql graphiql
actuator/env actuator/heapdump server-status telescope horizon _debug debug console"

check_path() {
  local p=$1 level=$2 code sum body
  code=$(code_of "$TARGET/$p")
  [ "$code" = 200 ] || return 0
  body=$(body_of "$TARGET/$p" | head -c 4000)
  sum=$(body_of "$TARGET/$p" | cksum)
  if [ "$base_code" = 200 ] && [ "$sum" = "$base_sum" ]; then return 0; fi # simple page de repli
  case "$p" in
    .env*) echo "$body" | grep -qE '^[A-Za-z_][A-Za-z0-9_]*=' || return 0 ;;
    .git/config) echo "$body" | grep -q '\[core\]' || return 0 ;;
    .git/HEAD) echo "$body" | grep -q '^ref:' || return 0 ;;
  esac
  if [ "$level" = crit ]; then fail "/$p est accessible (200)"; else warn "/$p est accessible (200) : vérifier qu'il est protégé ou fermé en production"; fi
}

for p in $CRIT; do check_path "$p" crit; done
for p in $PANELS; do check_path "$p" panel; done

# Cartes de sources (.map) des fichiers JavaScript de la page d'accueil
home=$(body_of "$TARGET/")
maps_found=0
for js in $(printf '%s' "$home" | grep -oE 'src="[^"]+\.js[^"]*"' | sed -E 's/^src="//; s/"$//' | head -10); do
  case "$js" in
    http*) u=$js ;;
    /*) u="$TARGET$js" ;;
    *) u="$TARGET/$js" ;;
  esac
  u=${u%%\?*}
  mc=$(code_of "$u.map")
  if [ "$mc" = 200 ] && body_of "$u.map" | head -c 200 | grep -q '"version"'; then
    fail "carte de sources publique : ${u#"$TARGET"}.map (expose le code source)"
    maps_found=1
  elif body_of "$u" | tail -c 300 | grep -q 'sourceMappingURL='; then
    warn "$js référence une carte de sources (sourceMappingURL) : à retirer en production"
  fi
done
[ "$maps_found" -eq 0 ] && pass "aucune carte de sources publique trouvée sur les scripts de la page d'accueil"

# Listage de dossiers
for d in uploads/ static/ files/ backup/ assets/; do
  if [ "$(code_of "$TARGET/$d")" = 200 ] && body_of "$TARGET/$d" | grep -qi 'Index of /'; then
    fail "/$d affiche le contenu du dossier (listage activé)"
  fi
done

[ "$FAIL" -eq 0 ] && [ "$WARN" -eq 0 ] && pass "aucun fichier sensible ni panneau d'administration accessible"
finish
