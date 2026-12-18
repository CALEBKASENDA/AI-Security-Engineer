#!/usr/bin/env bash
# Vérifie les scripts d'attaque : ils doivent crier sur l'app vulnérable et rester muets sur l'app durcie.
# Usage : bash scripts/selftest/selftest.sh   (aucun accès réseau externe, ports 18081 et 18082 en local)
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SCRIPTS=$(cd "$DIR/.." && pwd)
PV=18081
PH=18082
WORK=$(mktemp -d)
fails=0

python3 -I "$DIR/demo_app.py" --mode vulnerable --port "$PV" &
PID_V=$!
python3 -I "$DIR/demo_app.py" --mode hardened --port "$PH" &
PID_H=$!
cleanup() { kill "$PID_V" "$PID_H" 2> /dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

for port in "$PV" "$PH"; do
  for _ in $(seq 1 50); do
    curl -s -o /dev/null "http://127.0.0.1:$port/" && break
    sleep 0.1
  done
done

export COOKIE='sid=ordinary-user-session'
export ERR_ENDPOINT=/api/json # route de l'app de démonstration qui reçoit du JSON
count_fail() { grep -c '\[FAIL\]' "$1" || true; }

( cd "$WORK" && OUT="$WORK/v.txt" bash "$SCRIPTS/run-all.sh" "http://127.0.0.1:$PV" > "$WORK/v.out" 2>&1 )
( cd "$WORK" && OUT="$WORK/h.txt" bash "$SCRIPTS/run-all.sh" "http://127.0.0.1:$PH" > "$WORK/h.out" 2>&1 )
FV=$(count_fail "$WORK/v.out")
FH=$(count_fail "$WORK/h.out")
echo "App vulnérable : $FV échec(s) détecté(s) (attendu : au moins 20)"
echo "App durcie     : $FH échec(s) (attendu : 0)"
[ "$FV" -ge 20 ] || { echo "ERREUR : trop peu de failles détectées sur l'app vulnérable"; fails=1; }
if [ "$FH" -ne 0 ]; then
  echo "ERREUR : fausses alertes sur l'app durcie :"
  grep '\[FAIL\]' "$WORK/h.out"
  fails=1
fi

# Chaque catégorie doit être détectée sur l'app vulnérable
for needle in "Content-Security-Policy absente" "est accessible" "origine étrangère est acceptée" "HttpOnly absent" \
  "aucune limitation" "révèle des détails" "XSS" "SQL" "CSRF" "webhook répond" "accepté (2" "carte de sources publique"; do
  grep -q "\[FAIL\].*$needle" "$WORK/v.out" || { echo "ERREUR : non détecté sur l'app vulnérable : $needle"; fails=1; }
done

# Garde-fou : une cible non locale doit être refusée
if bash "$SCRIPTS/check-headers.sh" https://exemple.com > /dev/null 2>&1; then
  echo "ERREUR : le garde-fou n'a pas refusé une cible distante"; fails=1
else
  echo "Garde-fou : cible distante refusée (OK)"
fi

# Scanner de secrets : une clé commitée puis supprimée doit être retrouvée dans l'historique
REPO="$WORK/repo"
mkdir "$REPO"
(
  cd "$REPO" && git init -q && git config user.email t@t.test && git config user.name t
  key="sk_live_$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)"
  printf 'STRIPE_SECRET_KEY=%s\n' "$key" > config.txt
  git add -A && git commit -q -m "ajout"
  git rm -q config.txt && git commit -q -m "retrait"
)
if python3 -I "$SCRIPTS/secret_scan.py" "$REPO" > "$WORK/s.out" 2>&1; then
  echo "ERREUR : la clé supprimée mais présente dans l'historique n'a pas été détectée"; fails=1
else
  grep -q "dans l'historique" "$WORK/s.out" && echo "Scanner de secrets : clé retrouvée dans l'historique (OK)" || { echo "ERREUR : sortie du scanner inattendue"; fails=1; }
fi
grep -q 'sk_live_[A-Za-z0-9]\{12\}' "$WORK/s.out" && { echo "ERREUR : le scanner affiche une valeur de clé non masquée"; fails=1; }

if [ "${SELFTEST_VERBOSE:-0}" = "1" ]; then
  echo "----- sortie app vulnérable -----"; cat "$WORK/v.out"
  echo "----- sortie app durcie -----"; cat "$WORK/h.out"
fi

if [ "$fails" -eq 0 ]; then echo "AUTOTEST RÉUSSI"; else echo "AUTOTEST ÉCHOUÉ"; fi
exit "$fails"
