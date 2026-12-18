# Playbook d'attaque (point 25)

Ce que les scripts de `scripts/` ne peuvent pas deviner car cela dépend de l'appli. À jouer **uniquement sur un environnement local ou de test appartenant à l'utilisateur**. Remplace `$BASE`, les routes, les champs et les cookies par ceux de l'appli. Chaque attaque a un résultat attendu : si le résultat est différent, c'est une faille à corriger puis à rejouer.

```bash
BASE=http://localhost:3000
```

## Argent (4 et 5)

Prix et quantités falsifiés (attendu : 400/422, ou total inchangé recalculé par le serveur) :

```bash
curl -s -X POST $BASE/api/checkout -H 'Content-Type: application/json' -b cookies.txt \
  -d '{"items":[{"productId":"ID_REEL","qty":1,"price":1}],"total":1,"currency":"XXX"}'
curl -s -X POST $BASE/api/checkout -H 'Content-Type: application/json' -b cookies.txt \
  -d '{"items":[{"productId":"ID_REEL","qty":-5}]}'                       # quantité négative
curl -s -X POST $BASE/api/checkout -H 'Content-Type: application/json' -b cookies.txt \
  -d '{"items":[{"productId":"ID_REEL","qty":1}],"couponCode":"INEXISTANT"}'
```

Webhook falsifié : lance `bash scripts/check-webhook.sh $BASE/webhooks/stripe` (sans signature, mauvaise signature, rejeu). Attendu : 400/401/403, jamais 2xx.

Page « succès » sans payer : ouvre directement `/checkout/success?order=ID` (ou la route équivalente) sans avoir payé : la commande ne doit pas passer à « payée » et rien ne doit être livré.

Course critique (code promo utilisé en double, double remboursement, double crédit) :

```bash
seq 1 20 | xargs -P 20 -I{} curl -s -o /dev/null -w '%{http_code}\n' -X POST $BASE/api/coupons/redeem \
  -H 'Content-Type: application/json' -b cookies.txt -d '{"code":"PROMO10"}' | sort | uniq -c
```

Attendu : une seule réussite. Plusieurs 200 = absence de verrou/contrainte unique en base.

## Formulaires (6 à 9)

Charges XSS (attendu : affichées comme texte, jamais exécutées ; à tester en stocké ET réfléchi) :

```
<script>alert(1)</script>    "><img src=x onerror=alert(1)>    javascript:alert(1)    <svg onload=alert(1)>
```

Charges SQL/NoSQL (attendu : aucune erreur SQL, aucun changement de comportement) :

```
'    ' OR '1'='1    '; SELECT pg_sleep(5)--    1 UNION SELECT NULL--
{"email":{"$ne":null},"password":{"$ne":null}}    # NoSQL en JSON
```

Champs en trop (affectation de masse) : ajoute `"role":"admin"`, `"isAdmin":true`, `"verified":true`, `"price":0`, `"userId":"AUTRE_ID"` à l'inscription, au profil et à toute création/modification. Attendu : refus ou champ ignoré, vérifié ensuite en base/par lecture du profil.

Valeurs extrêmes : chaîne de 1 Mo, tableau de 100 000 éléments, entier géant, JSON profondément imbriqué : attendu 400/413, pas de plantage.

Upload : `bash scripts/check-upload.sh $BASE/api/upload fichier` (types interdits, double extension, nom `../`, mauvais MIME, gros fichier). Attendu : rejet 4xx. Vérifie aussi qu'un fichier accepté ne s'exécute pas quand on l'ouvre via son URL.

## Comptes (10 à 13)

Lien de réinitialisation (attendu : 2e usage refusé, lien expiré refusé, ancien lien refusé après une nouvelle demande) :

```bash
curl -s -X POST $BASE/api/reset -d 'token=TOKEN&password=NouveauMdp123!'   # 1re fois : OK
curl -s -X POST $BASE/api/reset -d 'token=TOKEN&password=AutreMdp456!'    # 2e fois : doit échouer
```

Pour l'expiration : demande un lien, attends 31 minutes (ou avance l'horloge de l'environnement de test, ou modifie l'`expires_at` en base de test), puis utilise-le.

Énumération de comptes : la réponse (texte, code, **durée**) de « mot de passe oublié » et de connexion est identique pour un e-mail existant et inexistant.

Déconnexion qui invalide vraiment :

```bash
curl -s -c jar.txt -X POST $BASE/api/login -d 'email=a@test.fr&password=...'
cp jar.txt old.txt
curl -s -b jar.txt -X POST $BASE/api/logout
curl -s -o /dev/null -w '%{http_code}\n' -b old.txt $BASE/api/me     # attendu : 401 (pas 200)
```

JWT : décode le jeton, puis (a) change `alg` en `none` et retire la signature, (b) modifie `sub`/`role` sans re-signer, (c) attends/force l'expiration. Attendu : 401 dans les trois cas.

```bash
b64() { printf '%s' "$1" | base64 | tr -d '=\n' | tr '/+' '_-'; }
H=$(b64 '{"alg":"none","typ":"JWT"}'); P=$(b64 '{"sub":"1","role":"admin"}')
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $H.$P." $BASE/api/admin/users
```

IDOR : connecte-toi en A, note l'`id` d'une ressource de A ; rejoue avec la session de B sur `GET/PUT/DELETE /api/<ressource>/<id de A>`. Attendu : 403/404. Essaie aussi les identifiants voisins (`id+1`).

Routes admin : `bash scripts/check-auth.sh $BASE` avec la liste de routes admin, d'abord sans cookie (attendu 401/302 vers connexion), puis avec le cookie d'un utilisateur ordinaire (attendu 403). Falsifie aussi un cookie/champ de rôle.

Force brute : voir le point 19 (`bash scripts/check-rate-limit.sh`).

## Session (14 et 15)

`bash scripts/check-cookies.sh $BASE/api/login` pour les drapeaux. CSRF : `bash scripts/check-csrf.sh $BASE/api/profile --cookie 'sid=...'` (requête de modification avec un `Origin` étranger et sans jeton : attendu 403). Aucune modification ne doit marcher en `GET`.

## Réseau et ménage (16 à 23)

`bash scripts/run-all.sh $BASE` lance les contrôles génériques : redirection HTTPS, en-têtes, CORS, cookies, fichiers exposés, erreurs bavardes, limites de requêtes. Puis à la main : provoque des erreurs (JSON cassé, identifiant inexistant, méthode inattendue) et vérifie l'absence de pile d'appels, chemin ou requête SQL dans la réponse.

## Trace (24)

Après les attaques ci-dessus, lis les journaux : les connexions ratées en série, les 401/403/429, les signatures de webhook invalides y figurent-ils ? Cherche des fuites :

```bash
grep -rniE 'password|passwd|authorization|bearer |set-cookie|cvv|card_number|4[0-9]{12}([0-9]{3})?' chemin/des/logs | head
```

Attendu : aucune valeur sensible (seulement des noms de champs masqués).

## Secrets (1 à 3)

`bash scripts/scan-secrets.sh .` (historique et fichiers), puis cherche dans le build servi : `grep -rE 'sk_live|sk_test|AKIA|-----BEGIN' build dist .next/static 2>/dev/null`.

## Compte rendu

Pour chaque attaque : commande jouée, résultat obtenu, résultat attendu, verdict (`Tenu` ou `Faille`). Les failles vont dans le rapport avec leur gravité ; une fois corrigées, **rejoue** l'attaque et note le nouveau résultat.
