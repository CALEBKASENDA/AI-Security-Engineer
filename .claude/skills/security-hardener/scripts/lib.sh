#!/usr/bin/env bash
# lib.sh : fonctions communes des scripts d'attaque. À charger avec `. lib.sh`, pas à lancer.
#
# GARDE-FOU : ces scripts n'attaquent que des cibles locales (localhost, 127.x, ::1, *.localhost,
# *.test, *.local). Pour viser un staging distant qui t'appartient, il faut dire explicitement :
#   ALLOW_REMOTE=1 I_OWN_THIS_TARGET=yes bash scripts/check-xxx.sh https://staging.exemple.com
# Ne vise jamais une production ni le site d'un tiers.

PASS=0; FAIL=0; WARN=0; SKIP=0
if [ -t 1 ]; then
  C_R=$'\033[31m'; C_G=$'\033[32m'; C_Y=$'\033[33m'; C_B=$'\033[34m'; C_0=$'\033[0m'
else
  C_R=""; C_G=""; C_Y=""; C_B=""; C_0=""
fi

pass() { PASS=$((PASS + 1)); printf '%s[PASS]%s %s\n' "$C_G" "$C_0" "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '%s[FAIL]%s %s\n' "$C_R" "$C_0" "$*"; }
warn() { WARN=$((WARN + 1)); printf '%s[WARN]%s %s\n' "$C_Y" "$C_0" "$*"; }
skip() { SKIP=$((SKIP + 1)); printf '%s[SKIP]%s %s\n' "$C_B" "$C_0" "$*"; }
info() { printf '%s[INFO]%s %s\n' "$C_B" "$C_0" "$*"; }

summary() {
  printf 'Résumé %s : PASS=%d FAIL=%d WARN=%d SKIP=%d\n' "${SCRIPT_NAME:-}" "$PASS" "$FAIL" "$WARN" "$SKIP"
  [ "$FAIL" -eq 0 ]
}
finish() { summary; local s=$?; exit "$s"; }

CURL_BASE=(--silent --show-error --max-time 20)
[ "${INSECURE:-0}" = "1" ] && CURL_BASE+=(--insecure)

scheme_of() { case "$1" in https://*) echo https ;; http://*) echo http ;; *) echo "" ;; esac; }

host_of() {
  # extrait l'hôte d'une URL (sans schéma, identifiants, port ni crochets IPv6)
  printf '%s' "$1" | sed -E 's#^[A-Za-z]+://##; s#[/?\#].*$##; s#^.*@##; s#:[0-9]+$##; s#^\[(.*)\]$#\1#'
}

is_local() {
  case "$1" in
    localhost | 127.* | ::1 | *.localhost | *.test | *.local) return 0 ;;
  esac
  return 1
}

guard_target() {
  local url=$1 h
  case "$url" in
    http://* | https://*) ;;
    *) echo "URL invalide (http:// ou https:// attendu) : $url" >&2; exit 2 ;;
  esac
  h=$(host_of "$url")
  if is_local "$h"; then return 0; fi
  if [ "${ALLOW_REMOTE:-}" = "1" ] && [ "${I_OWN_THIS_TARGET:-}" = "yes" ]; then
    warn "cible distante $h autorisée explicitement par l'utilisateur"
    return 0
  fi
  {
    echo "REFUS : $h n'est pas une cible locale."
    echo "Ces scripts n'attaquent que localhost/127.x/*.test/*.local par défaut."
    echo "Pour un staging distant qui t'appartient : ALLOW_REMOTE=1 I_OWN_THIS_TARGET=yes bash <script> <url>"
  } >&2
  exit 2
}

# Code HTTP seul. Usage : code_of [options curl] URL
code_of() {
  local c
  c=$(curl "${CURL_BASE[@]}" -o /dev/null -w '%{http_code}' "$@" 2> /dev/null) || true
  echo "${c:-000}"
}

# En-têtes de réponse (CR retirés). Usage : headers_of [options curl] URL
headers_of() {
  curl "${CURL_BASE[@]}" -D - -o /dev/null "$@" 2> /dev/null | tr -d '\r' || true
}

# Valeur d'un en-tête dans un bloc d'en-têtes lu sur stdin. Usage : echo "$H" | hdr nom
hdr() { grep -i "^$1:" | head -1 | sed -E 's/^[^:]*:[[:space:]]*//' || true; }

# Corps seul. Usage : body_of [options curl] URL
body_of() { curl "${CURL_BASE[@]}" "$@" 2> /dev/null || true; }
