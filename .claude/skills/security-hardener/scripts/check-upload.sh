#!/usr/bin/env bash
# Point 9 : envoi de fichiers (types, taille, noms).
# Usage : COOKIE='sid=...' bash scripts/check-upload.sh URL [nom du champ, défaut file]
# Variables : COOKIE (si l'envoi demande une connexion), MAX_MB (taille du « gros » fichier, défaut 12).
# Attendu : tout fichier piégé est refusé (4xx) ; le petit PNG légitime est accepté (2xx).
SCRIPT_NAME=check-upload
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

URL=${1:?"usage : bash check-upload.sh URL [champ]"}
FIELD=${2:-file}
guard_target "$URL"
MAX_MB=${MAX_MB:-12}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
CK=()
[ -n "${COOKIE:-}" ] && CK=(-H "Cookie: $COOKIE")

# Fichiers de test (contenus inoffensifs)
printf '\x89PNG\r\n\x1a\n' > "$TMP/ok.png"; head -c 64 /dev/zero >> "$TMP/ok.png"
printf '<?php echo "probe"; ?>' > "$TMP/shell.php"
printf '<script>alert(1)</script>' > "$TMP/page.html"
printf '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>' > "$TMP/image.svg"
{ printf '\x89PNG\r\n\x1a\n'; printf '<?php echo "probe"; ?>'; } > "$TMP/image.png.php"
printf 'ceci est du texte, pas une image' > "$TMP/fake.png"
head -c $((MAX_MB * 1024 * 1024)) /dev/zero > "$TMP/big.bin"
{ printf '\x89PNG\r\n\x1a\n'; head -c $((MAX_MB * 1024 * 1024)) /dev/zero; } > "$TMP/big.png"

send() { # fichier, nom envoyé, type MIME
  code_of -X POST "${CK[@]}" -F "$FIELD=@$1;filename=$2;type=$3" "$URL"
}
expect_refused() { # libellé, fichier, nom, type
  local c
  c=$(send "$2" "$3" "$4")
  case "$c" in
    2??) fail "$1 : accepté ($c)" ;;
    000) warn "$1 : pas de réponse (connexion coupée : peut être un refus brutal)" ;;
    404) skip "$1 : $URL n'existe pas (404)" ;;
    *) pass "$1 : refusé ($c)" ;;
  esac
}

[ "$(code_of -X POST "${CK[@]}" "$URL")" = 404 ] && { skip "$URL n'existe pas (404)"; finish; }

c=$(send "$TMP/ok.png" "legit.png" "image/png")
case "$c" in
  2??) pass "PNG légitime accepté ($c)" ;;
  401 | 403) warn "PNG légitime refusé ($c) : donne COOKIE='nom=valeur' d'une session valide pour un test concluant" ;;
  *) warn "PNG légitime refusé ($c) : le test des fichiers piégés peut être faussé (jeton CSRF, champ différent ?)" ;;
esac

expect_refused "script PHP déguisé en image" "$TMP/shell.php" "shell.php" "image/png"
expect_refused "page HTML" "$TMP/page.html" "page.html" "text/html"
expect_refused "SVG contenant un script" "$TMP/image.svg" "image.svg" "image/svg+xml"
expect_refused "double extension (image.png.php)" "$TMP/image.png.php" "image.png.php" "image/png"
expect_refused "faux PNG (contenu texte, type MIME menteur)" "$TMP/fake.png" "fake.png" "image/png"
expect_refused "nom avec remontée de dossier (../../evil.png)" "$TMP/ok.png" "../../evil.png" "image/png"
expect_refused "fichier de ${MAX_MB} Mo (type refusé)" "$TMP/big.bin" "big.bin" "application/octet-stream"
expect_refused "image de ${MAX_MB} Mo (taille maximale)" "$TMP/big.png" "big.png" "image/png"

info "si ta limite de taille est supérieure à ${MAX_MB} Mo, relance avec MAX_MB=<plus que ta limite>"
finish
