# Module M1 : API et GraphQL

À activer si le projet expose une API (REST, GraphQL, tRPC) utilisée par un front, une appli mobile ou des tiers. Les points 1 à 24 s'appliquent toujours ; ce module ajoute ce qui est propre aux API (inspiré de l'OWASP API Security Top 10).

## Contrôles

**M1.1 Autorisation au niveau de l'objet (BOLA/IDOR).** Pour chaque route qui prend un identifiant (`/orders/:id`, `?userId=`, champ `userId` dans le corps) : le serveur vérifie que la ressource appartient à l'utilisateur connecté (ou qu'il a le droit via un rôle). Ne te fie jamais à un identifiant venu du client pour désigner « moi » : lis l'utilisateur dans la session/le jeton.
- Attaque : connecte-toi avec le compte A, récupère l'`id` d'une ressource de A, rejoue la requête avec le jeton de B : attendu 403 ou 404.

**M1.2 Autorisation au niveau de la fonction.** Chaque méthode (GET, POST, PUT, DELETE) et chaque route a sa règle. Une route admin ne s'ouvre pas en changeant la méthode HTTP ou en ajoutant `/v1/` devant. Cherche les anciennes versions d'API (`/api/v1`, `/old`, `/internal`) restées ouvertes.

**M1.3 Exposition excessive de données.** Les réponses ne renvoient que les champs utiles : pas de `password_hash`, `reset_token`, `stripe_customer_id`, `is_admin`, e-mails d'autres utilisateurs. Utilise des DTO/serializers explicites (liste blanche de champs), pas `SELECT *` renvoyé tel quel.

**M1.4 Affectation de masse.** Le corps accepté est décrit par un schéma strict (point 6). Test : ajoute `"role":"admin"`, `"price":0`, `"verified":true`, `"userId":"<autre>"` à un POST/PUT.

**M1.5 Pagination et plafonds.** Toute liste a une limite maximale (`limit` ≤ 100) et un défaut ; taille de corps limitée (ex. 100 Ko JSON) ; temps d'exécution borné. Sans cela, `?limit=1000000` fait tomber ou vide la base.

**M1.6 Authentification des API.** Jetons à expiration courte, clés d'API hachées en base et révocables, pas de clé dans l'URL (elle finit dans les logs). Les erreurs 401/403 sont cohérentes. Pas de route « health » ou « debug » qui renvoie des informations internes.

**M1.7 Inventaire.** Liste les routes réelles (routeur du framework, `OPENAPI`, `grep` des déclarations) et compare avec ce que le front utilise : les routes oubliées, de test ou de debug sont à fermer. Swagger/OpenAPI public coupé en production (point 20).

**M1.8 Appels sortants (SSRF).** Si le serveur télécharge une URL fournie par l'utilisateur (aperçu de lien, import d'image, webhook sortant) : liste blanche de domaines, refus des adresses privées/locales (`127.0.0.1`, `10.0.0.0/8`, `169.254.169.254` = métadonnées cloud), pas de suivi aveugle des redirections, délai maximal.

## GraphQL en plus

- Introspection et interface de test (GraphiQL, Playground, Apollo Sandbox) désactivées en production (point 20).
- Limite de **profondeur** (ex. 8) et de **complexité** des requêtes ; refuse les requêtes qui s'imbriquent à l'infini (`user { friends { friends { ... } } }`).
- **Autorisation dans chaque résolveur** (ou une couche de règles type `graphql-shield`), pas seulement à l'entrée : chaque champ sensible vérifie le droit.
- Limite le **batching** et les alias (un seul appel qui contient 1 000 tentatives de connexion contourne le rate limit par requête). Compte le rate limit par opération, pas seulement par requête HTTP.
- Désactive les suggestions de champs dans les messages d'erreur (`Did you mean ...`) en production.
- Persisted queries ou liste d'opérations autorisées si l'API n'a qu'un seul client.

## Attaques à rejouer (point 25)

Voir `references/attack-playbook.md` (IDOR, affectation de masse, JWT, course critique). Ajoute pour GraphQL : requête d'introspection (`{__schema{types{name}}}`) refusée ; requête imbriquée profonde refusée ; requête avec 100 alias de `login` limitée.
