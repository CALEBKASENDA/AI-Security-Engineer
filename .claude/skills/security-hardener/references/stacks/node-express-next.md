# Guide de stack : Node.js (Express, Next.js, Nest, Fastify)

Détection : `package.json` avec `express`, `next`, `@nestjs/core` ou `fastify`. Gestionnaire : lis `packageManager` ou le fichier de verrouillage (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`). Les extraits sont en Express/TypeScript : transpose-les au framework réel.

## Secrets et variables (points 1 à 3)

Valide l'environnement au démarrage : l'app refuse de démarrer si une variable manque.

```ts
// env.ts
import { z } from "zod";
const schema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]),
  PUBLIC_HOST: z.string().min(1),
  DATABASE_URL: z.string().url(),
  SESSION_SECRET: z.string().min(32),
  STRIPE_SECRET_KEY: z.string().startsWith("sk_"),
  STRIPE_WEBHOOK_SECRET: z.string().startsWith("whsec_"),
  ALLOWED_ORIGINS: z.string().min(1), // liste séparée par des virgules
});
export const env = schema.parse(process.env);
```

- Next.js : seules les variables `NEXT_PUBLIC_*` partent au navigateur. Vite : `VITE_*`. CRA : `REACT_APP_*`. Aucun secret ne porte ces préfixes.
- Contrôle après build : `grep -rE "sk_live|sk_test|SECRET|PRIVATE" .next/static dist build 2>/dev/null` doit ne rien trouver.
- Next.js : un composant sans `"use client"` reste côté serveur, mais tout ce qui est importé par un composant client est publié. Ajoute `import "server-only"` aux modules qui lisent des secrets.

## Prix et paiement (points 4 et 5)

```ts
const checkoutSchema = z.object({
  items: z.array(z.object({
    productId: z.string().uuid(),
    qty: z.number().int().min(1).max(20),
  })).min(1).max(50),
  couponCode: z.string().max(40).optional(),
}).strict(); // refuse tout champ inconnu (price, total, currency...)

app.post("/api/checkout", requireAuth, async (req, res) => {
  const { items } = checkoutSchema.parse(req.body);
  const { rows } = await db.query(
    "SELECT id, price_cents, currency FROM products WHERE id = ANY($1) AND active",
    [items.map(i => i.productId)]
  );
  // total recalculé ici à partir de rows, jamais de req.body
});
```

Webhook Stripe : le corps doit être **brut** et la route déclarée **avant** `express.json()`.

```ts
app.post("/webhooks/stripe", express.raw({ type: "application/json" }), async (req, res) => {
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, req.headers["stripe-signature"] as string, env.STRIPE_WEBHOOK_SECRET);
  } catch { return res.sendStatus(400); }

  // Idempotence : INSERT INTO processed_events(id) VALUES ($1) ON CONFLICT DO NOTHING ; si 0 ligne, sortir.
  if (event.type === "checkout.session.completed") {
    // relire la commande en base, comparer montant et devise avec event.data.object, puis seulement alors livrer
  }
  res.sendStatus(200);
});
app.use(express.json({ limit: "100kb" })); // APRÈS la route du webhook
```

Next.js (App Router) : `const body = await req.text();` puis `constructEvent(body, sig, secret)`.

## Formulaires (points 6 à 9)

- Validation : zod `.strict()` sur body, query et params. Dans Nest : `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })`.
- Server Actions Next.js : ce sont des points d'entrée publics. Valide et autorise **à l'intérieur** de chaque action.
- XSS : React échappe par défaut. Cherche `dangerouslySetInnerHTML`, `innerHTML`, `href={...}` avec une valeur utilisateur. HTML riche : `DOMPurify.sanitize(html)` (avec `isomorphic-dompurify` côté serveur).
- SQL : `db.query("... WHERE id = $1", [id])` (pg). Prisma : `$queryRaw` en template tagué est sûr, `$queryRawUnsafe` avec concaténation ne l'est pas. Sequelize : `replacements`/`bind`. Mongo/Mongoose : `String(req.body.email)` ou `express-mongo-sanitize` contre `{"$ne": null}`.
- Upload (multer) :

```ts
const ALLOWED = ["image/png", "image/jpeg", "image/webp"];
const upload = multer({
  storage: multer.diskStorage({
    destination: UPLOAD_DIR, // hors du dossier public
    filename: (_req, _file, cb) => cb(null, crypto.randomUUID()),
  }),
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => cb(null, ALLOWED.includes(file.mimetype)),
});
// Puis vérifie la signature réelle (le type MIME envoyé est falsifiable) :
import { fileTypeFromFile } from "file-type";
const ft = await fileTypeFromFile(req.file!.path);
if (!ft || !ALLOWED.includes(ft.mime)) { await fs.unlink(req.file!.path); return res.sendStatus(415); }
```

Côté proxy aussi : `client_max_body_size 5m;` (nginx).

## Comptes (points 10 à 13)

Mot de passe oublié : jeton haché, 30 minutes, usage unique, consommation atomique.

```ts
const token = crypto.randomBytes(32).toString("hex");
const hash = crypto.createHash("sha256").update(token).digest("hex");
await db.query(
  "INSERT INTO password_resets(user_id, token_hash, expires_at) VALUES ($1, $2, now() + interval '30 minutes')",
  [user.id, hash]
);
// Envoyer `token` par email. À la consommation, en une seule requête atomique :
// UPDATE password_resets SET used_at = now()
//  WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING user_id
// Si aucune ligne : refuser. Sinon changer le mot de passe et détruire les sessions de l'utilisateur.
```

Hachage :

```ts
import argon2 from "argon2";
const hash = await argon2.hash(password, { type: argon2.argon2id });
const ok = await argon2.verify(hash, password);
// bcrypt : bcrypt.hash(password, 12)
```

Session Express (cookies, point 14) :

```ts
app.set("trust proxy", 1); // derrière un proxy/hébergeur, sinon Secure ne marche pas
app.use(session({
  name: "__Host-sid", secret: env.SESSION_SECRET, resave: false, saveUninitialized: false,
  store: redisStore, // jamais MemoryStore en production
  cookie: { httpOnly: true, secure: true, sameSite: "lax", maxAge: 8 * 3600 * 1000, path: "/" },
}));
// Connexion réussie : req.session.regenerate(...) avant d'y mettre l'utilisateur.
// Déconnexion : req.session.destroy(...) puis res.clearCookie("__Host-sid").
```

Auth et admin (points 11 et 13) :

```ts
const requireAuth = (req, res, next) => req.session.userId ? next() : res.sendStatus(401);
const requireAdmin = async (req, res, next) => {
  const u = await db.getUser(req.session.userId); // rôle relu en base à chaque requête
  return u?.role === "admin" ? next() : res.sendStatus(403);
};
app.use("/api/admin", requireAuth, requireAdmin);
```

JWT : `jwt.verify(token, secret, { algorithms: ["HS256"] })`, jamais `jwt.decode` seul.

**Next.js :** une faille de contournement du middleware (CVE-2025-29927) a permis de sauter l'authentification faite uniquement dans `middleware.ts`. Mets Next.js à jour **et** vérifie l'accès dans chaque route et chaque couche d'accès aux données, pas seulement dans le middleware.

## Session et réseau (points 15 à 19)

CSRF : contrôle d'`Origin` sur toute méthode qui modifie (en plus de `SameSite`), ou jeton avec `csrf-csrf` (`csurf` est abandonné).

```ts
const allowed = new Set(env.ALLOWED_ORIGINS.split(","));
app.use((req, res, next) => {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  if (req.path.startsWith("/webhooks/")) return next(); // protégés par signature
  return allowed.has(req.get("origin") ?? "") ? next() : res.sendStatus(403);
});
```

HTTPS et en-têtes :

```ts
app.use((req, res, next) =>
  req.secure ? next() : res.redirect(301, `https://${env.PUBLIC_HOST}${req.originalUrl}`)); // hôte fixe, pas req.headers.host
app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: { useDefaults: true, directives: {
    "script-src": ["'self'", "https://js.stripe.com"],
    "frame-src": ["https://js.stripe.com"],
    "connect-src": ["'self'", "https://api.stripe.com"],
    "frame-ancestors": ["'none'"],
  }},
  hsts: { maxAge: 31536000, includeSubDomains: true },
  referrerPolicy: { policy: "strict-origin-when-cross-origin" },
  frameguard: { action: "deny" },
})); // helmet ajoute aussi X-Content-Type-Options: nosniff
```

Next.js : mêmes en-têtes via `headers()` dans `next.config.js` ; ajoute `poweredByHeader: false`. Les source maps de production sont désactivées par défaut (`productionBrowserSourceMaps: false`) : vérifie que personne ne l'a mis à `true`.

CORS :

```ts
app.use(cors({
  origin: (origin, cb) => cb(null, !origin || allowed.has(origin)),
  credentials: true, methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
  allowedHeaders: ["Content-Type", "Authorization"],
}));
```

Plafond de requêtes (`express-rate-limit` + `rate-limit-redis` dès qu'il y a plusieurs instances) :

```ts
const loginLimiter = rateLimit({
  windowMs: 15 * 60_000, limit: 10, standardHeaders: "draft-7", legacyHeaders: false,
  store: new RedisStore({ sendCommand: (...a: string[]) => redis.sendCommand(a) }),
  keyGenerator: (req) => `${req.ip}:${String(req.body?.email ?? "").toLowerCase()}`,
});
app.post("/api/login", loginLimiter, loginHandler);
// idem : /api/register (5/h), /api/forgot-password (3/h), puis un plafond global sur /api (100/min).
// Selon la version de express-rate-limit, utilise son helper IPv6 pour la clé IP.
```

## Ménage et trace (points 20 à 24)

- `NODE_ENV=production` partout (hébergeur compris). Gestionnaire d'erreurs final : `res.status(500).json({ error: "Erreur interne", id })` et détail dans les logs seulement.
- `npm audit --omit=dev`, `npm ci` en production, lockfile commité. Pas de `npm audit fix --force` sans accord. Vérifie que chaque paquet de `package.json` existe vraiment (noms inventés par l'IA).
- Paquets inutiles : `npx depcheck` ou `npx knip`.
- Fichiers exposés : n'expose pas la racine du projet (`express.static(".")`) ; sers uniquement `public/`.
- Journaux (pino), avec masquage :

```ts
const logger = pino({ redact: {
  paths: ["req.headers.authorization", "req.headers.cookie", "*.password", "*.token", "*.card", "*.cvv"],
  censor: "[masqué]",
}});
logger.warn({ event: "login_failed", ip: req.ip, email_hash: sha256(email), route: req.path }, "security");
```
