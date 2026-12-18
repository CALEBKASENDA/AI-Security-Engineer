#!/usr/bin/env bash
# Point 5 : un webhook de paiement refuse tout appel sans signature valide.
# Usage : bash scripts/check-webhook.sh URL_DU_WEBHOOK
# L'événement envoyé est factice (identifiants bidon). Attendu : jamais de 2xx.
# Si tu obtiens un 2xx, vérifie en base qu'aucune commande n'a été marquée payée.
SCRIPT_NAME=check-webhook
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$DIR/lib.sh"

URL=${1:?"usage : bash check-webhook.sh URL_DU_WEBHOOK"}
guard_target "$URL"

EVENT='{"id":"evt_probe_0001","type":"checkout.session.completed","data":{"object":{"id":"cs_probe_0001","payment_status":"paid","amount_total":1,"currency":"usd"}}}'

if [ "$(code_of -X GET "$URL")" = 404 ] && [ "$(code_of -X POST -d "$EVENT" "$URL")" = 404 ]; then
  skip "$URL n'existe pas (404) : donne l'adresse réelle du webhook"
  finish
fi

try() { # libellé, options curl...
  local label=$1 c
  shift
  c=$(code_of -X POST -H 'Content-Type: application/json' "$@" -d "$EVENT" "$URL")
  case "$c" in
    2??) fail "$label : le webhook répond $c (il doit refuser) : vérifie qu'aucune commande n'a été validée" ;;
    000) warn "$label : pas de réponse" ;;
    *) pass "$label : refusé ($c)" ;;
  esac
}

try "sans signature"
try "signature Stripe fausse" -H 'Stripe-Signature: t=1700000000,v1=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef'
try "rejeu d'un très ancien horodatage" -H 'Stripe-Signature: t=1000000000,v1=0000000000000000000000000000000000000000000000000000000000000000'
try "signature HMAC générique fausse" -H 'X-Signature: deadbeef' -H 'X-Hub-Signature-256: sha256=deadbeef'
try "signature Paystack/Flutterwave fausse" -H 'x-paystack-signature: deadbeef' -H 'verif-hash: deadbeef'

finish
