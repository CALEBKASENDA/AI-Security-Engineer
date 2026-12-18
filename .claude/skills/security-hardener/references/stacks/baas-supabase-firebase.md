# Guide de stack : applis « sans serveur » (Supabase, Firebase)

Les applis codées avec une IA utilisent souvent Supabase ou Firebase directement depuis le navigateur. Ici **le navigateur parle à la base** : si les règles d'accès sont absentes ou trop larges, n'importe qui peut lire, modifier ou supprimer les données avec la clé publique de l'appli. C'est la faille n°1 de ce type d'appli.

Détection : `@supabase/supabase-js`, `supabase/` (migrations, config), `firebase`, `firebase.json`, `firestore.rules`, `storage.rules`, `database.rules.json`.

## Supabase

Clés (points 1 à 3) :
- Clé `anon` / publishable : **publique par conception**, peut être dans le front **à condition que RLS soit actif partout**.
- Clé `service_role` / secret : contourne toute protection. **Jamais** dans le front, jamais dans un préfixe `NEXT_PUBLIC_`/`VITE_`, jamais commitée. Si elle a fuité : Project Settings → API Keys → la régénérer (et les clés JWT si nécessaire).

Row Level Security (RLS), points 6 et 13 :

```sql
-- Vérifier les tables du schéma public sans RLS :
SELECT schemaname, tablename, rowsecurity FROM pg_tables WHERE schemaname = 'public' AND NOT rowsecurity;

ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY "orders_select_own" ON public.orders FOR SELECT TO authenticated
  USING ((SELECT auth.uid()) = user_id);
CREATE POLICY "orders_insert_own" ON public.orders FOR INSERT TO authenticated
  WITH CHECK ((SELECT auth.uid()) = user_id);
-- Pas de policy UPDATE/DELETE = interdit. Les montants et statuts de paiement ne se modifient jamais depuis le client.
```

- Chaque table du schéma `public` a RLS activé **et** au moins une policy utile. RLS actif sans policy = tout refusé (sûr, mais l'appli peut casser : teste).
- Une policy `USING (true)` sur une table de données utilisateur est une faille.
- Rôle admin : stocké dans une table à part ou dans `app_metadata` (modifiable seulement côté serveur), **jamais** dans `user_metadata` (modifiable par l'utilisateur).
- Fonctions RPC : `SECURITY DEFINER` contourne RLS ; ajoute `SET search_path = ''` et vérifie `auth.uid()` dans la fonction ; retire `EXECUTE` à `anon` si inutile.
- Vues : en Postgres récent, `WITH (security_invoker = true)` pour que la vue respecte RLS.
- Storage : policies sur `storage.objects` par bucket ; bucket privé par défaut, URL signées ; limite de taille et types MIME autorisés réglés sur le bucket (point 9).
- Prix et paiement (points 4 et 5) : calcul et webhook dans une **Edge Function** ou un serveur, avec la clé `service_role` lue depuis les secrets de la fonction (`supabase secrets set`). La fonction vérifie la signature du webhook sur le corps brut.
- Auth : confirmation d'email activée, durée de vie du lien de réinitialisation réglée (Authentication → Settings → durée d'expiration du lien/OTP : 1800 s maximum), rate limits Auth activés, URL de redirection (`Site URL` et `Redirect URLs`) limitées à tes domaines, inscription publique désactivée si elle n'est pas voulue.
- Contrôle : `supabase db lint` et les « Security Advisors » du tableau de bord signalent les tables sans RLS et les fonctions risquées.
- Attaque (point 25) : avec la clé `anon` seule, `curl "$SUPABASE_URL/rest/v1/<table>?select=*" -H "apikey: $ANON" -H "Authorization: Bearer $ANON"` ne doit rien renvoyer de privé ; essaie de lire la ligne d'un autre utilisateur et d'écrire dans `role`/`price`.

## Firebase

- Règles Firestore/Storage/Realtime Database : jamais `allow read, write: if true;` ni `if request.time < timestamp.date(...)` laissé en « mode test » après expiration.

```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /orders/{orderId} {
      allow read: if request.auth != null && resource.data.userId == request.auth.uid;
      allow create: if request.auth != null && request.resource.data.userId == request.auth.uid
                    && !('status' in request.resource.data) && !('price' in request.resource.data);
      allow update, delete: if false;     // le paiement et le statut se changent côté serveur
    }
    match /{document=**} { allow read, write: if false; }   // tout le reste fermé
  }
}
```

- La config web Firebase (`apiKey`, `projectId`...) est publique : ce n'est pas un secret. La protection vient des **règles** et d'**App Check**. Les clés de compte de service (`serviceAccountKey.json`, `FIREBASE_PRIVATE_KEY`) sont des secrets serveur : jamais dans le front ni dans Git.
- Cloud Functions : vérifie `request.auth` (callable) ou le jeton ID (`admin.auth().verifyIdToken`) ; recalcule les prix côté fonction ; webhook avec signature du prestataire ; secrets via `firebase functions:secrets:set`.
- Rôle admin : custom claims posés par le serveur (`setCustomUserClaims`), lus dans les règles via `request.auth.token.admin == true`.
- Storage : règles par chemin, limite `request.resource.size < 5 * 1024 * 1024` et `request.resource.contentType.matches('image/.*')`.
- Active App Check, restreins la clé API web aux domaines autorisés (console Google Cloud → Identifiants), active la protection contre l'énumération d'emails, règle la durée du lien de réinitialisation (modèle d'email Authentication).
- Test : le « Simulateur de règles » de la console, et l'émulateur (`firebase emulators:start`) avec des tests de règles (`@firebase/rules-unit-testing`) qui vérifient qu'un utilisateur B ne lit pas les données de A.
- Journaux : Cloud Logging pour les fonctions ; ne journalise ni jeton, ni mot de passe, ni donnée bancaire.
